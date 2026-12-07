# Fiche organe – backend + app

Node.js + Express + SQLite. The server also serves the web page (`public/index.html`), so there is one thing to deploy.

## Run locally
    npm install
    npm start          # http://localhost:3000/#roulement-c3

Accounts (demo defaults): `admin` / `admin` and `oper` / `oper`.
**Before real use set `ADMIN_PASSWORD` and `OPER_PASSWORD` (and `SESSION_SECRET`) as environment variables** – with the defaults anyone who finds the URL can read, edit and delete everything.

## Roles (enforced by the server, not only by the screen)
| | admin | oper |
|---|---|---|
| Fiche organe (MTTF, history) – see / edit / add / delete | yes | no |
| Maintenance autonome: stats and "tags par mois" chart | yes | no |
| List of tags | yes (with "Découvert par") | yes (without "Découvert par") |
| Lancer un tag (with photo) | yes | yes |
| Edit / delete tags | yes | no |
| Download ZIP (tags.csv + photos/) | yes | no |

"Découvert par" is set by the server from the logged-in account, never from what the browser sends.

## Data
`DATA_DIR` (default `./data`) holds `app.db` (SQLite) and `uploads/` (photos). Demo data is created on first start; delete the admin-visible items you don't want from the app itself.
Each QR code points to `https://YOUR-HOST/#organ-id` (ids: `roulement-c3`, `garniture-p12`, `joint-verin`). New organs: add rows to the `organs` table (an "add organ" screen is not built yet).

## Deploy on Render
1. Push this folder to a GitHub repo, then Render → New → Blueprint → select the repo (uses `render.yaml`).
2. Set `ADMIN_PASSWORD` and `OPER_PASSWORD` when asked.
Render free instances have an ephemeral filesystem (database and photos are lost on restart/redeploy) and cannot attach a disk, so use a paid instance with the disk from `render.yaml`, or another host with a persistent volume. GitHub Pages cannot run this server.

## SAP
Today the data is entered in the app. The server is the right place to add a scheduled SAP read (OData / export) that fills `failures` and `organs.hours`.
