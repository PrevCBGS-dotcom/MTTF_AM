"use strict";

// The Express app serves files from ./public, while the checked-in application
// page lives at the repository root. Copy it into the static directory before
// the server starts so both local and Render deployments serve the UI at /.
const fs = require("node:fs");
const path = require("node:path");

const root = __dirname;
const source = path.join(root, "index.html");
const publicDir = path.join(root, "public");
const destination = path.join(publicDir, "index.html");

if (!fs.existsSync(source)) {
  throw new Error(`Application page not found: ${source}`);
}

fs.mkdirSync(publicDir, { recursive: true });
fs.copyFileSync(source, destination);
console.log(`Prepared static application page: ${destination}`);
