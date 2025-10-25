# Supabase-Shopify API

## Description

API de démonstration pour gérer des utilisateurs, rôles, produits Shopify et webhooks.
Permet :

* Inscription / authentification JWT
* Gestion des rôles et permissions
* Création et listing de produits Shopify
* Upload d’images pour produits (rôle PREMIUM)
* Génération et utilisation de clés API
* Webhooks Shopify pour incrémenter `sales_count`
* Listing des bestsellers par utilisateur

---

## Prérequis

* Node.js >= 18
* npm ou yarn
* Compte Supabase avec :

  * Table `users` : id, nom, email, motdepasse, role_id, password_updated_at
  * Table `roles` : id, nom, can_post_login, can_get_my_user, can_get_users, can_post_products, can_post_product_image
  * Table `products` : id, shopify_id, created_by, sales_count
  * Table `api_keys` : id, key, nom, user_id
* Compte Shopify dev avec access token

---

## Installation

1. Cloner le projet

```bash
git clone <repo-url>
cd project-folder
```

2. Installer les dépendances

```bash
npm install
```

3. Créer un fichier `.env` à la racine :

```
PORT=3000
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_KEY=your-supabase-key
JWT_SECRET=supersecret
SHOPIFY_STORE_URL=https://your-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=your-shopify-token
SHOPIFY_WEBHOOK_SECRET=your-webhook-secret
DISABLE_WEBHOOK_HMAC=true
```

---

## Lancer le serveur

```bash
node index.js
```

Le serveur par défaut sur `http://localhost:3000`.