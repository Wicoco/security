import express from "express";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

dotenv.config();

const app = express();
app.use(express.json());

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);
const JWT_SECRET = process.env.JWT_SECRET || "supersecret";
const PORT = process.env.PORT || 3000;

// Charger le rôle USER par défaut au démarrage

let DEFAULT_ROLE_ID = null;

(async () => {
  const { data } = await supabase
    .from("roles")
    .select("id")
    .eq("nom", "USER")
    .single();
  DEFAULT_ROLE_ID = data?.id;
  console.log("🧩 Rôle par défaut USER chargé :", DEFAULT_ROLE_ID);
})();

// Middleware d’authentification + autorisation

const authorize = (requiredPermission = null) => {
  return async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: "Token manquant" });

    const token = authHeader.split(" ")[1];

    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      const { id, password_updated_at } = decoded;

      // Récupération du user et du rôle
      const { data: user, error } = await supabase
        .from("users")
        .select("id, email, nom, password_updated_at, role_id, roles(*)")
        .eq("id", id)
        .single();

      if (error || !user) throw new Error("Utilisateur introuvable");

      // Si le mot de passe a changé depuis le token → invalide
      if (
        new Date(user.password_updated_at).getTime() !==
        new Date(password_updated_at).getTime()
      ) {
        return res
          .status(401)
          .json({ error: "Token expiré (mot de passe modifié)" });
      }

      // Vérifier le rôle
      const role = user.roles;
      if (!role) return res.status(403).json({ error: "Aucun rôle associé" });

      // Vérifier les permissions selon la route
      if (requiredPermission && !role[requiredPermission]) {
        return res.status(403).json({ error: "Permission refusée" });
      }

      req.user = user;
      next();
    } catch (err) {
      return res.status(401).json({ error: "Token invalide ou expiré" });
    }
  };
};

// Endpoint de santé

app.get("/health", (req, res) => {
  res.json({ test: "hello world" });
});

// Inscription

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

// Connexion (limite 1 tentative / 5s, JWT 1h)

app.post("/login", async (req, res) => {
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

  // Vérifier si le rôle peut se connecter
  if (!user.roles?.can_post_login)
    return res.status(403).json({ error: "Ce rôle ne peut pas se connecter" });

  // Vérifier délai entre tentatives
  const now = new Date();
  if (
    user.last_login_attempt &&
    now - new Date(user.last_login_attempt) < 5000
  ) {
    return res
      .status(429)
      .json({ error: "Trop de tentatives, réessaye dans 5 secondes" });
  }

  await supabase
    .from("users")
    .update({ last_login_attempt: now })
    .eq("id", user.id);

  const valid = await bcrypt.compare(motdepasse, user.motdepasse);
  if (!valid) return res.status(401).json({ error: "Mot de passe incorrect" });

  // Génération du token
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

// Récupérer ses infos

app.get("/my-user", authorize("can_get_my_user"), async (req, res) => {
  const { id } = req.user;

  const { data: user, error } = await supabase
    .from("users")
    .select("id, nom, email, roles(nom)")
    .eq("id", id)
    .single();

  if (error) return res.status(404).json({ error: "Utilisateur introuvable" });
  res.json({ user });
});

// Récupérer la liste de tous les utilisateurs (ADMIN only)

app.get("/users", authorize("can_get_users"), async (req, res) => {
  const { data, error } = await supabase
    .from("users")
    .select("id, nom, email, roles(nom)");

  if (error) return res.status(500).json({ error: error.message });
  res.json({ users: data });
});

//  Changer son mot de passe (expire les anciens tokens)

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

  res.json({ message: "Mot de passe modifié — anciens tokens invalidés" });
});

// Lancer le serveur
app.listen(PORT, () => console.log(`✅ API en ligne sur le port ${PORT}`));