const fs = require('fs');
const Database = require('better-sqlite3');

const dbPath = './data.db';
if (fs.existsSync(dbPath)) fs.unlinkSync(dbPath);

const db = new Database(dbPath);
const schema = fs.readFileSync('./schema.sql', 'utf8');
db.exec(schema);
console.log('Database initialized at', dbPath);
