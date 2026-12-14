// Demo Express-style API routes with intentional vulnerabilities for testing CipherLens
const fs = require("fs");
const cp = require("child_process");

const corsConfig = { origin: "*", credentials: true };

// Synthetic dummy API key matching Google API key shape
const MAPS_API_KEY = "AIzaSyDemoNotRealKey0000000000000000000";

// Unknown custom high-entropy token assigned to a secret variable
const WEBHOOK_SIGNING_SECRET = "v9K2mQ8xR4pL7nZ1cW6jB3tF5yH0dG9sA4eU";

function renderUserBio(container, userBio) {
  // DOM XSS sink
  container.innerHTML = userBio;
}

function mergePayload(target, input) {
  // Prototype pollution vector
  target["__proto__"].isAdmin = input.isAdmin;
  return target;
}

function runLegacyFormula(expr) {
  // Dynamic code execution
  return eval(expr);
}

function downloadInvoice(req, res) {
  // Path traversal sink
  const content = fs.readFileSync("/var/invoices/" + req.params.file, "utf8");
  res.send(content);
}

function runBackup(folder) {
  // Command injection sink
  cp.exec("tar -czf backup.tar.gz " + folder);
}
