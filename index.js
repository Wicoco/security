import express from "express";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import multer from "multer";
import crypto from "crypto";
import fetch from "node-fetch";

dotenv.config();

const app = express();
app.use(express.json());

// --- CONFIG --- //
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);
const JWT_SECRET = process.env.JWT_SECRET || "supersecret";
const PORT = process.env.PORT || 3000;
const upload = multer({ storage: multer.memoryStorage() });

// --- VARS --- //
let DEFAULT_ROLE_ID = null;

// --- CHARGER LE RÔLE USER PAR DÉFAUT --- //
(async () => {
  const { data } = await supabase
    .from("roles")
    .select("id")
    .eq("nom", "USER")
    .single();
  DEFAULT_ROLE_ID = data?.id || null;
  console.log("🧩 Rôle par défaut USER chargé :", DEFAULT_ROLE_ID);
})();

// --- MIDDLEWARE D’AUTH & AUTORISATION --- //
const authorize = (requiredPermission = null) => {
  return async (req, res, next) => {
    const tokenHeader = req.headers.authorization;
    const apiKey = req.headers["x-api-key"];

    let user = null;

    try {
      // --- Auth via API KEY --- //
      if (apiKey) {
        const { data: keyData, error: keyError } = await supabase
          .from("api_keys")
          .select("*, users(*, roles(*))")
          .eq("key", apiKey)
          .single();

        if (keyError || !keyData)
          return res.status(401).json({ error: "Clé API invalide" });
        user = keyData.users;

        // --- Auth via JWT --- //
      } else if (tokenHeader) {
        const token = tokenHeader.split(" ")[1];
        const decoded = jwt.verify(token, JWT_SECRET);
        const { id, password_updated_at } = decoded;

        const { data: dbUser, error } = await supabase
          .from("users")
          .select("*, roles(*)")
          .eq("id", id)
          .single();

        if (error || !dbUser) throw new Error("Utilisateur introuvable");

        if (
          new Date(dbUser.password_updated_at).getTime() !==
          new Date(password_updated_at).getTime()
        ) {
          return res
            .status(401)
            .json({ error: "Token expiré (mot de passe modifié)" });
        }
        user = dbUser;
      } else {
        return res
          .status(401)
          .json({ error: "Aucune méthode d'authentification fournie" });
      }

      // --- Vérification du rôle --- //
      const role = user.roles;
      if (!role) return res.status(403).json({ error: "Aucun rôle associé" });

      // --- Vérification des permissions --- //
      if (requiredPermission && !role[requiredPermission]) {
        return res.status(403).json({ error: "Permission refusée" });
      }

      req.user = user;
      next();
    } catch (err) {
      console.error("Erreur auth :", err.message);
      return res
        .status(401)
        .json({ error: "Token/API key invalide ou expiré" });
    }
  };
};

// --- HEALTHCHECK --- //
app.get("/health", (_, res) => res.json({ status: "ok" }));

// --- INSCRIPTION --- //
app.post("/register", async (req, res) => {
  const { nom, email, motdepasse } = req.body;
  if (!nom || !email || !motdepasse)
    return res.status(400).json({ error: "Champs manquants" });

  const hash = await bcrypt.hash(motdepasse, 10);

  const { data, error } = await supabase
    .from("users")
    .insert([{ nom, email, motdepasse: hash, role_id: DEFAULT_ROLE_ID }])
    .select();

  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json({ message: "Utilisateur créé", user: data[0] });
});

// --- LOGIN --- //
app.post("/login", async (req, res) => {
  const { email, motdepasse } = req.body;
  if (!email || !motdepasse)
    return res.status(400).json({ error: "Champs manquants" });

  const { data: user, error } = await supabase
    .from("users")
    .select(", roles()")
    .eq("email", email)
    .single();
  if (error || !user)
    return res.status(400).json({ error: "Utilisateur introuvable" });

  if (!user.roles?.can_post_login)
    return res.status(403).json({ error: "Ce rôle ne peut pas se connecter" });

  const valid = await bcrypt.compare(motdepasse, user.motdepasse);
  if (!valid) return res.status(401).json({ error: "Mot de passe incorrect" });

  const token = jwt.sign(
    {
      id: user.id,
      email: user.email,
      password_updated_at: user.password_updated_at,
    },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ token });
});

// --- MY USER --- //
app.get("/my-user", authorize("can_get_my_user"), async (req, res) => {
  const { id } = req.user;
  const { data, error } = await supabase
    .from("users")
    .select("id, nom, email, roles(nom)")
    .eq("id", id)
    .single();
  if (error) return res.status(404).json({ error: "Utilisateur introuvable" });
  res.json({ user: data });
});

// --- USERS --- //
app.get("/users", authorize("can_get_users"), async (_, res) => {
  const { data, error } = await supabase
    .from("users")
    .select("id, nom, email, roles(nom)");
  if (error) return res.status(500).json({ error: error.message });
  res.json({ users: data });
});

// --- CHANGER MOT DE PASSE --- //
app.post("/change-password", authorize(), async (req, res) => {
  const { id } = req.user;
  const { ancien, nouveau } = req.body;
  if (!ancien || !nouveau)
    return res.status(400).json({ error: "Champs manquants" });

  const { data: user, error } = await supabase
    .from("users")
    .select("*")
    .eq("id", id)
    .single();
  if (error || !user)
    return res.status(404).json({ error: "Utilisateur introuvable" });

  const valid = await bcrypt.compare(ancien, user.motdepasse);
  if (!valid)
    return res.status(401).json({ error: "Ancien mot de passe incorrect" });

  const hash = await bcrypt.hash(nouveau, 10);
  await supabase
    .from("users")
    .update({ motdepasse: hash, password_updated_at: new Date() })
    .eq("id", id);
  res.json({ message: "Mot de passe modifié" });
});

// --- GÉNÉRATION DE CLÉ API --- //
app.post("/api-keys", authorize(), async (req, res) => {
  const { nom } = req.body;
  if (!nom) return res.status(400).json({ error: "Nom requis" });

  const key = crypto.randomBytes(32).toString("hex");
  const { data, error } = await supabase
    .from("api_keys")
    .insert([{ key, nom, user_id: req.user.id }])
    .select();

  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json({ apiKey: data[0].key });
});

app.get("/api-keys", authorize(), async (req, res) => {
  const { data, error } = await supabase
    .from("api_keys")
    .select("id, nom, created_at")
    .eq("user_id", req.user.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ keys: data });
});

app.delete("/api-keys/:id", authorize(), async (req, res) => {
  const { id } = req.params;
  const { error } = await supabase
    .from("api_keys")
    .delete()
    .eq("id", id)
    .eq("user_id", req.user.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: "Clé supprimée" });
});

// --- SHOPIFY : CRÉER PRODUIT (+ IMAGE PREMIUM) --- //
app.post(
  "/products",
  authorize("can_post_products"),
  upload.single("image"),
  async (req, res) => {
    const { nom, prix } = req.body;
    if (!nom || !prix)
      return res.status(400).json({ error: "Nom et prix requis" });
    const role = req.user.roles;
    let imageUrl = null;

    try {
      if (req.file) {
        if (!role.can_post_product_image)
          return res
            .status(403)
            .json({ error: "Votre rôle ne permet pas d'envoyer une image" });

        const { data, error } = await supabase.storage
          .from("product-images")
          .upload(
            `${req.user.id}/${Date.now()}_${req.file.originalname}`,
            req.file.buffer,
            {
              contentType: req.file.mimetype,
            }
          );
        if (error) throw error;
        imageUrl = `${process.env.SUPABASE_URL}/storage/v1/object/public/product-images/${data.path}`;
      }

      const response = await fetch(
        `${process.env.SHOPIFY_STORE_URL}/admin/api/2024-10/products.json`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Shopify-Access-Token": process.env.SHOPIFY_ACCESS_TOKEN,
          },
          body: JSON.stringify({
            product: {
              title: nom,
              variants: [{ price: prix }],
              images: imageUrl ? [{ src: imageUrl }] : [],
            },
          }),
        }
      );

      const shopifyData = await response.json();
      const shopifyProduct = shopifyData.product;
      if (!shopifyProduct)
        return res
          .status(500)
          .json({ error: "Erreur Shopify", details: shopifyData });

      const { data: product, error: dbError } = await supabase
        .from("products")
        .insert([
          {
            shopify_id: shopifyProduct.id.toString(),
            created_by: req.user.id,
            sales_count: 0,
          },
        ])
        .select();
      if (dbError) throw dbError;

      res
        .status(201)
        .json({ message: "Produit créé", product: product[0], imageUrl });
    } catch (err) {
      console.error("Erreur création produit :", err);
      res.status(500).json({ error: "Erreur lors de la création du produit" });
    }
  }
);

// --- SHOPIFY : WEBHOOK VENTES --- //
app.post(
  "/webhooks/shopify-sales",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const hmac = req.headers["x-shopify-hmac-sha256"];
      const body = req.body;
      const digest = crypto
        .createHmac("sha256", process.env.SHOPIFY_WEBHOOK_SECRET)
        .update(body)
        .digest("base64");
      if (digest !== hmac)
        return res.status(401).json({ error: "Signature invalide" });

      const order = JSON.parse(body.toString());
      for (const line of order.line_items) {
        const shopify_id = line.product_id?.toString();
        const qty = line.quantity;
        if (!shopify_id) continue;
        await supabase.rpc("increment_sales", {
          p_shopify_id: shopify_id,
          p_qty: qty,
        });
      }
      res.json({ message: "Webhook traité" });
    } catch (err) {
      console.error("Erreur webhook:", err);
      res.status(400).json({ error: "Erreur webhook" });
    }
  }
);

// --- BESTSELLERS (PREMIUM) --- //
app.get("/my-bestsellers", authorize(), async (req, res) => {
  const { data, error } = await supabase
    .from("products")
    .select("*")
    .eq("created_by", req.user.id)
    .order("sales_count", { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  res.json({ bestsellers: data });
});

// --- SERVER --- //
app.listen(PORT, () => console.log({ PORT }));
