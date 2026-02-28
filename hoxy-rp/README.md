# 🎮 Hoxy RP — Backend + Frontend

> Stack : Node.js · Express · SQLite · JWT · Anti-DDoS · Anti-SQLi · Anti-XSS

---

## 📁 Structure du projet

```
hoxy-rp/
├── server.js        ← Back-end Node.js (API + sécurité)
├── index.html       ← Front-end (page officielle Hoxy RP)
├── package.json     ← Dépendances npm
├── .env.example     ← Modèle de configuration
├── .gitignore
└── README.md
```

---

## 🚀 Installation & Démarrage

### 1. Installer les dépendances

```bash
npm install
```

### 2. Configurer l'environnement

```bash
cp .env.example .env
```

Génère une clé JWT sécurisée et copie-la dans `.env` :

```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

Remplace `CHANGE_MOI_...` par la clé générée dans `.env`.

### 3. Lancer le serveur

```bash
node server.js
# ou en mode développement avec rechargement auto :
npx nodemon server.js
```

Le terminal affichera :
```
🚀 Hoxy RP Backend  →  http://localhost:3000/api/v1/
💚 Health           →  http://localhost:3000/health
```

### 4. Ouvrir le front-end

Dans VS Code, clique droit sur `index.html` → **"Open with Live Server"**  
Le site s'ouvre sur `http://localhost:5500`

> ℹ️ Le front appelle automatiquement l'API sur `http://localhost:3000`

---

## 🔒 Sécurité — Ce qui est protégé

| Menace | Protection |
|--------|------------|
| DDoS | Rate limit 3 couches (Nginx + express-rate-limit + slow-down) |
| Injection SQL | 100% requêtes paramétrées (zéro concaténation) |
| XSS | Sanitisation custom + CSP headers (Helmet) |
| Brute force | Max 5 tentatives login / 15 min par IP |
| Timing attack | bcrypt comparé même pour les users inexistants |
| CSRF / HPP | hpp middleware |
| NoSQL injection | express-mongo-sanitize |
| Path traversal | Détection `../` dans l'URL |
| Scanners malveillants | Blocage sqlmap, nikto, nmap, etc. |
| Tokens volés | Refresh token rotation (invalidé à chaque usage) |

---

## 📡 Endpoints API

Base URL : `http://localhost:3000/api/v1`

### Auth
| Méthode | Route | Description |
|---------|-------|-------------|
| POST | `/auth/register` | Créer un compte |
| POST | `/auth/login` | Connexion → retourne JWT |
| POST | `/auth/refresh` | Renouveler le token |
| POST | `/auth/logout` | Déconnexion |
| GET  | `/auth/me` | Profil utilisateur |

### Candidatures
| Méthode | Route | Description |
|---------|-------|-------------|
| POST | `/applications` | Soumettre une candidature |
| GET  | `/applications/mine` | Mes candidatures |
| GET  | `/applications` | Toutes (staff/admin) |
| PATCH | `/applications/:id` | Accepter/Refuser (staff/admin) |

### Updates
| Méthode | Route | Description |
|---------|-------|-------------|
| GET  | `/updates` | Liste des updates publiées |
| GET  | `/updates/:id` | Détail d'une update |
| POST | `/updates` | Créer (admin) |
| PATCH | `/updates/:id` | Modifier (admin) |
| DELETE | `/updates/:id` | Supprimer (admin) |

### Admin
| Méthode | Route | Description |
|---------|-------|-------------|
| GET  | `/admin/users` | Liste des utilisateurs |
| PATCH | `/admin/users/:id/role` | Changer le rôle |
| POST | `/admin/users/:id/ban` | Bannir |
| POST | `/admin/users/:id/unban` | Débannir |
| GET  | `/admin/stats` | Statistiques |

---

## 🗄️ Base de données

Par défaut en **mémoire** (`:memory:`) — données perdues au redémarrage.  
Pour **persister**, change dans `.env` :

```env
DB_PATH=./data/hoxy.db
```

Tables : `users`, `refresh_tokens`, `job_applications`, `updates`

---

## ⚙️ Variables d'environnement

| Variable | Défaut | Description |
|----------|--------|-------------|
| `JWT_SECRET` | — | **Obligatoire** — clé secrète JWT |
| `NODE_ENV` | `development` | `production` en prod |
| `PORT` | `3000` | Port du serveur |
| `ALLOWED_ORIGINS` | `localhost:5500` | Origins CORS autorisées |
| `DB_PATH` | `:memory:` | Chemin de la BDD SQLite |
| `LOGIN_MAX_ATTEMPTS` | `5` | Tentatives login max / 15 min |
| `BCRYPT_ROUNDS` | `12` | Rounds de hachage |

---

## 🏗️ Déploiement en production

1. Mets `NODE_ENV=production` dans `.env`
2. Configure `ALLOWED_ORIGINS` avec ton vrai domaine
3. Utilise `DB_PATH=./data/hoxy.db` pour persister les données
4. Place `index.html` dans `/var/www/hoxy-rp/` pour Nginx
5. Lance avec PM2 : `pm2 start server.js --name hoxy-rp`

---

*Hoxy RP — RôlePlay Français sur Roblox — 2026*
