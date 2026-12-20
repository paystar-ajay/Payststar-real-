// Chhota file-based database (data.json). Shuru karne ke liye theek hai;
// bade scale par Postgres/MongoDB par jaana chahiye.
const fs = require('fs');
const path = require('path');
const FILE = path.join(__dirname, 'data.json');
let data = { users: [], payments: [] };
try { data = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) {}
function save() {
  fs.writeFileSync(FILE + '.tmp', JSON.stringify(data));
  fs.renameSync(FILE + '.tmp', FILE);
}
module.exports = { data, save };
