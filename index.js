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

// express.json pour toutes les routes sauf le webhook (express.raw)
app.use(express.json());

// CONFIG //
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);
const JWT_SECRET = process.env.JWT_SECRET || "supersecret";
const PORT = process.env.PORT || 3000;
const upload = multer({ storage: multer.memoryStorage() });
const STORAGE_BUCKET = process.env.SUPABASE_STORAGE_BUCKET || "product-images";
const SHOPIFY_API_VERSION = process.env.SHOPIFY_API_VERSION || "2024-10";

// VARS //
let DEFAULT_ROLE_ID = null;

// Ensure default roles exist and load DEFAULT_ROLE_ID //
async function ensureRolesAndLoadDefault() {
  try {
    // insert defaults if missing
    (await supabase.rpc) ? null : null;
    await supabase
      .from("roles")
      .insert(
        [
          {
            nom: "ADMIN",
            can_post_login: true,
            can_get_my_user: true,
            can_get_users: true,
            can_post_products: true,
            can_post_product_image: true,
          },
          {
            nom: "USER",
            can_post_login: true,
            can_get_my_user: true,
            can_get_users: false,
            can_post_products: true,
            can_post_product_image: false,
          },
          {
            nom: "PREMIUM",
            can_post_login: true,
            can_get_my_user: true,
            can_get_users: false,
            can_post_products: true,
            can_post_product_image: true,
          },
          {
            nom: "BAN",
            can_post_login: false,
            can_get_my_user: false,
            can_get_users: false,
            can_post_products: false,
            can_post_product_image: false,
          },
        ],
        { returning: "minimal" }
      )
      .then(() => {})
      .catch(() => {
        /* ignore conflicts */
      });

    // load USER role id
    const { data, error } = await supabase
      .from("roles")
      .select("id")
      .eq("nom", "USER")
      .single();
    if (error || !data) {
      console.warn(
        "Role USER introuvable après tentative d'insertion :",
        error?.message || "not found"
      );
      DEFAULT_ROLE_ID = null;
    } else {
      DEFAULT_ROLE_ID = data.id;
    }
    console.log(" Rôle par défaut USER chargé :", DEFAULT_ROLE_ID);
  } catch (err) {
    console.error("Erreur ensureRolesAndLoadDefault :", err);
  }
}

ensureRolesAndLoadDefault();

// Middleware d’auth & authorizer
const authorize = (requiredPermission = null) => {
  return async (req, res, next) => {
    const tokenHeader = req.headers.authorization;
    const apiKey = req.headers["x-api-key"];
    let user = null;

    try {
      // Auth via API KEY
      if (apiKey) {
        const { data: keyData, error: keyError } = await supabase
          .from("api_keys")
          // récupérer la row + user relation (si foreign key user_id)
          .select(
            "*, users(id, nom, email, role_id, password_updated_at, roles(*) )"
          )
          .eq("key", apiKey)
          .single();

        if (keyError || !keyData) {
          return res.status(401).json({ error: "Clé API invalide" });
        }
        user = keyData.users;
        if (!user) {
          const { data: u } = await supabase
            .from("users")
            .select("*, roles(*)")
            .eq("id", keyData.user_id)
            .single();
          user = u;
        }
      }

      // Auth via JWT
      else if (tokenHeader) {
        const parts = tokenHeader.split(" ");
        if (parts.length !== 2 || parts[0] !== "Bearer") {
          return res
            .status(401)
            .json({ error: "Header Authorization mal formé" });
        }
        const token = parts[1];
        let decoded;
        try {
          decoded = jwt.verify(token, JWT_SECRET);
        } catch (err) {
          return res
            .status(401)
            .json({ error: "Token invalide ou expiré", details: err.message });
        }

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

      // Vérification rôle
      const role = user.roles;
      if (!role) return res.status(403).json({ error: "Aucun rôle associé" });

      // Vérification permission
      if (requiredPermission && !role[requiredPermission]) {
        return res.status(403).json({ error: "Permission refusée" });
      }

      req.user = user;
      next();
    } catch (err) {
      console.error("Erreur auth :", err?.message || err);
      return res
        .status(401)
        .json({ error: "Authentification invalide", details: err?.message });
    }
  };
};

// Routes

// Health
app.get("/health", (_, res) => res.json({ test: "coucou le monde !" }));

// Register
app.post("/register", async (req, res) => {
  try {
    const { nom, email, motdepasse } = req.body;
    if (!nom || !email || !motdepasse)
      return res.status(400).json({ error: "Champs manquants" });

    const hash = await bcrypt.hash(motdepasse, 10);

    const { data, error } = await supabase
      .from("users")
      .insert([{ nom, email, motdepasse: hash, role_id: DEFAULT_ROLE_ID }])
      .select("id, nom, email, role_id")
      .single();

    if (error)
      return res
        .status(500)
        .json({ error: "Erreur création utilisateur", details: error.message });

    res.status(201).json({ message: "Utilisateur créé", user: data });
  } catch (err) {
    console.error("Register error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// Login (avec rate-limit 5s)
app.post("/login", async (req, res) => {
  try {
    const { email, motdepasse } = req.body;
    if (!email || !motdepasse)
      return res.status(400).json({ error: "Champs manquants" });

    const { data: user, error } = await supabase
      .from("users")
      .select("*, roles(*)")
      .eq("email", email)
      .single();

    if (error || !user)
      return res.status(400).json({ error: "Utilisateur introuvable" });

    // check role permission to login
    if (!user.roles?.can_post_login)
      return res
        .status(403)
        .json({ error: "Ce rôle ne peut pas se connecter" });

    // rate limit: 1 tentative toutes les 5s
    const now = new Date();
    if (
      user.last_login_attempt &&
      now - new Date(user.last_login_attempt) < 5000
    ) {
      return res
        .status(429)
        .json({ error: "Trop de tentatives. Réessayer dans 5 secondes." });
    }
    await supabase
      .from("users")
      .update({ last_login_attempt: now })
      .eq("id", user.id);

    // check password
    const valid = await bcrypt.compare(motdepasse, user.motdepasse);
    if (!valid)
      return res.status(401).json({ error: "Mot de passe incorrect" });

    // create JWT including password_updated_at to allow revocation on password change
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
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// My user
app.get("/my-user", authorize("can_get_my_user"), async (req, res) => {
  try {
    const { id } = req.user;
    const { data, error } = await supabase
      .from("users")
      .select("id, nom, email, roles(nom)")
      .eq("id", id)
      .single();
    if (error || !data)
      return res
        .status(404)
        .json({ error: "Utilisateur introuvable", details: error?.message });
    res.json({ user: data });
  } catch (err) {
    console.error("/my-user error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// Users (list) — requires can_get_users
app.get("/users", authorize("can_get_users"), async (_, res) => {
  try {
    const { data, error } = await supabase
      .from("users")
      .select("id, nom, email, roles(nom)");
    if (error)
      return res
        .status(500)
        .json({ error: "Erreur lecture users", details: error.message });
    res.json({ users: data });
  } catch (err) {
    console.error("/users error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// Change password (invalidate tokens by updating password_updated_at)
app.post("/change-password", authorize(), async (req, res) => {
  try {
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

    res.json({ message: "Mot de passe modifié — anciens tokens invalidés" });
  } catch (err) {
    console.error("/change-password error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// API Keys: create / list / delete
app.post("/api-keys", authorize(), async (req, res) => {
  try {
    const { nom } = req.body;
    if (!nom) return res.status(400).json({ error: "Nom requis" });

    const key = "sk_" + crypto.randomBytes(32).toString("hex");
    const { data, error } = await supabase
      .from("api_keys")
      .insert([{ key, nom, user_id: req.user.id }])
      .select()
      .single();
    if (error)
      return res
        .status(500)
        .json({ error: "Erreur création clé", details: error.message });
    res.status(201).json({ apiKey: data.key });
  } catch (err) {
    console.error("/api-keys POST error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

app.get("/api-keys", authorize(), async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("api_keys")
      .select("id, nom, created_at")
      .eq("user_id", req.user.id);
    if (error)
      return res
        .status(500)
        .json({ error: "Erreur listage clés", details: error.message });
    res.json({ keys: data });
  } catch (err) {
    console.error("/api-keys GET error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

app.delete("/api-keys/:id", authorize(), async (req, res) => {
  try {
    const { id } = req.params;
    const { error } = await supabase
      .from("api_keys")
      .delete()
      .eq("id", id)
      .eq("user_id", req.user.id);
    if (error)
      return res
        .status(500)
        .json({ error: "Erreur suppression clé", details: error.message });
    res.json({ message: "Clé supprimée" });
  } catch (err) {
    console.error("/api-keys DELETE error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// Create product (Shopify) — supports upload or Supabase public image URL
app.post(
  "/products",
  authorize("can_post_products"),
  upload.single("image"),
  async (req, res) => {
    try {
      const { nom, prix, imageUrl: providedImageUrl } = req.body;
      if (!nom || !prix)
        return res.status(400).json({ error: "Nom et prix requis" });

      const role = req.user.roles;
      let imageUrl = null;

      // Si l'utilisateur fournit une image en upload
      if (req.file) {
        if (!role.can_post_product_image)
          return res
            .status(403)
            .json({ error: "Votre rôle ne permet pas d'envoyer une image" });

        const filename = `${req.user.id}/${Date.now()}_${req.file.originalname}`;
        const { data: upData, error: upError } = await supabase.storage
          .from(STORAGE_BUCKET)
          .upload(filename, req.file.buffer, {
            contentType: req.file.mimetype,
            upsert: false,
          });

        if (upError) {
          console.error("Upload image error:", upError);
          return res.status(500).json({
            error: "Erreur upload image",
            details: upError.message,
          });
        }

        imageUrl = `${process.env.SUPABASE_URL}/storage/v1/object/public/${STORAGE_BUCKET}/${upData.path}`;
      }

      // Si aucune image uploadée, mais une URL publique est fournie
      else if (providedImageUrl && providedImageUrl.startsWith("http")) {
        imageUrl = providedImageUrl;
      }

      // Création du produit sur Shopify
      const shopifyUrl = `${process.env.SHOPIFY_STORE_URL.replace(/\/$/, "")}/admin/api/${SHOPIFY_API_VERSION}/products.json`;
      const response = await fetch(shopifyUrl, {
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
      });

      const rawText = await response.text();
      if (!rawText) {
        console.error("Shopify API returned empty body");
        return res.status(500).json({
          error: "Shopify API: corps de réponse vide",
          details: `Status: ${response.status}`,
        });
      }

      let shopifyData;
      try {
        shopifyData = JSON.parse(rawText);
      } catch (e) {
        console.error("Shopify API non-JSON response:", rawText);
        return res.status(500).json({
          error: "Shopify a renvoyé une réponse non JSON",
          details: rawText.slice(0, 400),
        });
      }

      if (!response.ok) {
        console.error("Shopify API error:", shopifyData);
        return res.status(500).json({
          error: "Erreur Shopify",
          details: shopifyData,
        });
      }

      const shopifyProduct = shopifyData.product;
      if (!shopifyProduct)
        return res.status(500).json({
          error: "Réponse Shopify invalide",
          details: shopifyData,
        });

      const { data: product, error: dbError } = await supabase
        .from("products")
        .insert([
          {
            shopify_id: shopifyProduct.id.toString(),
            created_by: req.user.id,
            sales_count: 0,
          },
        ])
        .select()
        .single();

      if (dbError) {
        console.error("DB insert product error:", dbError);
        return res.status(500).json({
          error: "Erreur enregistrement produit",
          details: dbError.message,
        });
      }

      res.status(201).json({ message: "Produit créé", product, imageUrl });
    } catch (err) {
      console.error("POST /products error:", err);
      res.status(500).json({
        error: "Erreur lors de la création du produit",
        details: err.message,
      });
    }
  }
);

// Webhook Shopify (sales)
app.post(
  "/webhooks/shopify-sales",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const disableHmac =
        String(process.env.DISABLE_WEBHOOK_HMAC || "").toLowerCase() === "true";

      const bodyBuffer = req.body; // Buffer
      if (!Buffer.isBuffer(bodyBuffer)) {
        console.warn(
          "Webhook body is not Buffer (did express.json run earlier?)"
        );
        return res.status(400).json({ error: "Webhook body invalid" });
      }

      const hmacHeader = req.headers["x-shopify-hmac-sha256"];
      if (!disableHmac) {
        if (!hmacHeader)
          return res.status(401).json({ error: "Header HMAC manquant" });
        const computedDigest = crypto
          .createHmac("sha256", process.env.SHOPIFY_WEBHOOK_SECRET)
          .update(bodyBuffer)
          .digest("base64");
        if (computedDigest !== hmacHeader) {
          console.warn("HMAC mismatch", { computedDigest, hmacHeader });
          return res.status(401).json({ error: "Signature invalide" });
        }
      } else {
        console.log("⚠️ Webhook HMAC verification disabled (dev mode)");
      }

      const payload = JSON.parse(bodyBuffer.toString("utf8"));
      if (!payload?.line_items) {
        console.warn("Webhook payload does not include line_items");
        return res.status(400).json({ error: "Payload invalide" });
      }

      // iterate line items and increment sales_count
      for (const item of payload.line_items) {
        const shopifyId = item.product_id?.toString();
        const qty = parseInt(item.quantity || 1, 10);
        if (!shopifyId) continue;

        // use rpc or direct update
        try {
          await supabase.rpc("increment_sales", {
            p_shopify_id: shopifyId,
            p_qty: qty,
          });
        } catch (rpcErr) {
          // fallback to update query
          await supabase
            .from("products")
            .update({
              sales_count: supabase.raw("coalesce(sales_count,0) + ?", [qty]),
            })
            .eq("shopify_id", shopifyId);
        }
      }

      res.status(200).send("OK");
    } catch (err) {
      console.error("Erreur webhook:", err);
      res.status(500).json({ error: "Erreur webhook", details: err.message });
    }
  }
);

// My bestsellers
app.get("/my-bestsellers", authorize(), async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select("*")
      .eq("created_by", req.user.id)
      .order("sales_count", { ascending: false });

    if (error)
      return res
        .status(500)
        .json({ error: "Erreur lecture bestsellers", details: error.message });
    res.json({ bestsellers: data });
  } catch (err) {
    console.error("/my-bestsellers error:", err);
    res.status(500).json({ error: "Erreur serveur", details: err.message });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`✅ API en ligne sur le port ${PORT}`);
});
