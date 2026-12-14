import crypto from "crypto";
import { fileURLToPath } from "url";
import { dirname } from "path";
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

import fs from "fs";
import path from "path";

const DB_PATH = process.env.SIEVE_DB_PATH
  ? path.resolve(process.env.SIEVE_DB_PATH)
  : path.join(__dirname, '../data/sieve_db.json');

const csvData = `username,password
baraujo@acme.corp,ControlD#99
andre.araujo@acme.corp,CyberPass!
vanessa47@acme.corp,Thre@tIntel!
andre97@acme.corp,Fifa2026
tnascimento@acme.corp,CyberPass!
mircela42@acme.corp,Shod@n_Scan
marcelo61@acme.corp,Ubiquiti_Svn
rcastro@acme.corp,Matrix_2026
mircela56@acme.corp,SysAdmin#2026
pereira72@acme.corp,SonarPass!
gabriela69@acme.corp,GuardiaN_26
gabriela26@acme.corp,RootAccess!
costa.alecrim@acme.corp,Thre@tIntel!
fernando71@acme.corp,Fifa2026
fernando.silva@acme.corp,Ubiquiti_Svn
ralecrim@acme.corp,SecDemo@2026
fmendes@acme.corp,AlphaLeon99
mircela.mendes@acme.corp,SysAdmin#2026
cbrito@acme.corp,Shadow$88
pereira61@acme.corp,Thre@tIntel!
patricia.cunha@acme.corp,Admin#2026
cgomes@acme.corp,NordP@ss2026
vanessa.nascimento@acme.corp,SonarPass!
tiago.freitas@acme.corp,SonarPass!
santos67@acme.corp,Shadow$88
andre30@acme.corp,IntuneMDM!
rpinto@acme.corp,CyberPass!
rodrigues59@acme.corp,Guest7761
santos12@acme.corp,Admin#2026
souza28@acme.corp,Matrix_2026
amachado@acme.corp,Sphere_Auth26
rodrigues.freitas@acme.corp,Thre@tIntel!
matheus25@acme.corp,Shod@n_Scan
scardoso@acme.corp,GuardiaN_26
jribeiro@acme.corp,RootAccess!
claudio95@acme.corp,SecDemo@2026
ricardo.pinto@acme.corp,MalwareBlock!
fcunha@acme.corp,RootAccess!
ricardo36@acme.corp,VirusTotal#1
gabriela.ribeiro@acme.corp,Crypto_Key88
mircela.brito@acme.corp,Guest7761
fernando.brito@acme.corp,Thre@tIntel!
souza.rocha@acme.corp,Matrix_2026
patricia.mendes@acme.corp,GuardiaN_26
dribeiro@acme.corp,SecDemo@2026
jaraujo@acme.corp,GuardiaN_26
oliveira.almeida@acme.corp,RootAccess!
aalecrim@acme.corp,Sphere_Auth26
jalecrim@acme.corp,Sphere_Auth26
claudio77@acme.corp,SonarPass!`;

function evaluateCredential(cred, rules) {
  const failedRules = [];
  const pwd = cred.password || "";
  const user = cred.username || "";
  const email = cred.email || "";

  for (const rule of rules) {
    if (!rule.enabled) continue;

    switch (rule.type) {
      case "min_length": {
        const minL = parseInt(rule.value, 10) || 0;
        if (pwd.length < minL) {
          failedRules.push(rule.name);
        }
        break;
      }
      case "max_length": {
        const maxL = parseInt(rule.value, 10) || 128;
        if (pwd.length > maxL) {
          failedRules.push(rule.name);
        }
        break;
      }
      case "forbidden_pattern": {
        const list = rule.value.split(",").map((p) => p.trim().toLowerCase());
        const pwdLower = pwd.toLowerCase();
        for (const pattern of list) {
          if (pattern && pwdLower.includes(pattern)) {
            failedRules.push(rule.name);
            break;
          }
        }
        break;
      }
      case "no_special_char": {
        const regex = /^[a-zA-Z0-9_\-.@]+$/;
        if (user && !regex.test(user)) {
          failedRules.push(rule.name);
        }
        break;
      }
      case "required_special_char": {
        const regex = /[!@#$%^&*(),.?":{}|<>]/;
        if (!regex.test(pwd)) {
          failedRules.push(rule.name);
        }
        break;
      }
      case "regex_match": {
        try {
          const reqExp = new RegExp(rule.value, "i");
          if (reqExp.test(user) || reqExp.test(email) || reqExp.test(pwd)) {
            failedRules.push(rule.name);
          }
        } catch (e) {
          // ignore
        }
        break;
      }
    }
  }

  return {
    complianceStatus: failedRules.length > 0 ? "non_compliant" : "compliant",
    failedRules,
  };
}

function run() {
  if (!fs.existsSync(DB_PATH)) {
    console.error(`Database file not found at ${DB_PATH}`);
    console.error('Start the server first (npm run dev) and complete the initial admin setup before running npm run seed.');
    process.exit(1);
  }

  const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  const lines = csvData.trim().split('\n');
  const headers = lines[0].split(',');
  
  let added = 0;
  let updated = 0;
  const now = new Date().toISOString();

  for (let i = 1; i < lines.length; i++) {
    const parts = lines[i].split(',');
    if (parts.length < 2) continue;
    
    const emailVal = parts[0].trim();
    const password = parts[1].trim();
    const username = emailVal.split('@')[0] || 'unknown';
    const email = emailVal;

    // Check if duplicate already exists
    const matchIndex = db.credentials.findIndex(
      (c) => 
        c.email.toLowerCase() === email.toLowerCase() && 
        c.username.toLowerCase() === username.toLowerCase() &&
        c.password === password
    );

    const { complianceStatus, failedRules } = evaluateCredential({ username, email, password }, db.rules);

    if (matchIndex >= 0) {
      db.credentials[matchIndex] = {
        ...db.credentials[matchIndex],
        complianceStatus,
        failedRules,
        uploadedAt: now,
        internal: 'internal',
        breachDate: '2026-06-08'
      };
      updated++;
    } else {
      db.credentials.push({
        id: "cred_" + crypto.randomBytes(8).toString("hex"),
        username,
        email,
        password,
        url: "https://sonar.acme.corp/dashboard",
        source: "Vazamento Interno",
        uploadedAt: now,
        complianceStatus,
        failedRules,
        testStatus: "untested",
        testedAt: null,
        testResponse: null,
        cpf: "",
        internal: "internal",
        breachDate: "2026-06-08"
      });
      added++;
    }
  }

  const tempPath = `${DB_PATH}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tempPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tempPath, DB_PATH);
  console.log(`Seeding complete. Added: ${added}, Updated: ${updated}, Total Credentials: ${db.credentials.length}`);
}

run();
