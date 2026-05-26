# Budget App — with multi-user authentication

A personal budgeting app with Node.js/Express backend, SQLite database, and JWT-based authentication. Each user gets a private account with isolated data.

## Stack

| Layer | Tech |
|---|---|
| Frontend | Existing HTML/CSS/JS (unchanged) |
| Backend | Node.js + Express |
| Database | SQLite via better-sqlite3 |
| Auth | JWT (HTTP-only cookie) + bcrypt |

## Quick start

### 1. Install dependencies

```bash
npm install
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and set a strong JWT_SECRET
```

### 3. Start the server

```bash
# Development (auto-restarts on file change — Node 18+)
npm run dev

# Production
npm start
```

Open **http://localhost:3000** in your browser.

---

## How it works

### Auth flow

1. User visits `/` → served the login/signup page
2. After login, a **JWT is stored in an HTTP-only cookie** (not accessible to JavaScript — prevents XSS theft)
3. User is redirected to `/app`
4. On load, `/app` calls `/api/me` — if the cookie is missing or expired, it redirects back to `/`
5. All `/api/data/*` endpoints require a valid JWT; requests without one return `401`

### Data storage

All budget state is stored as a single JSON blob per user in the `user_data` table, under the key `budget_state`. This mirrors the previous `localStorage` approach exactly, so no schema changes were needed for the frontend.

```
users table:        id | email | password (hashed) | name | created_at
user_data table:    id | user_id | data_key | data_value (JSON) | updated_at
```

### API endpoints

| Method | Route | Auth | Description |
|---|---|---|---|
| POST | `/api/signup` | No | Create account |
| POST | `/api/login` | No | Log in, receive cookie |
| POST | `/api/logout` | No | Clear cookie |
| GET | `/api/me` | Yes | Get current user info |
| GET | `/api/data/:key` | Yes | Read a stored value |
| PUT | `/api/data/:key` | Yes | Write a stored value |
| DELETE | `/api/data/:key` | Yes | Delete a stored value |

### Security notes

- Passwords are hashed with **bcrypt** (12 salt rounds)
- JWTs are stored in **HTTP-only, SameSite=Lax cookies** — not localStorage
- All data endpoints validate the JWT server-side before returning anything
- Cross-user access is prevented at the database level (`WHERE user_id = ?`)
- Foreign keys are enforced at the SQLite level

## Project structure

```
budget-app/
├── server.js          # Express server, routes, auth logic
├── package.json
├── .env.example       # Copy to .env and set JWT_SECRET
├── .gitignore
├── data/              # Created automatically; holds budget.db
└── public/
    ├── index.html     # Login / signup page
    └── app.html       # The budgeting app (requires auth)
```

## Deploying to production

1. Set a strong `JWT_SECRET` in your environment
2. Run behind a reverse proxy (nginx/Caddy) with HTTPS
3. Consider adding `secure: true` to the cookie options in `server.js` once HTTPS is set up:
   ```js
   res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'Lax', ... });
   ```
