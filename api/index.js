const { loadConfig } = require('../src/config');
const { createJsonStore } = require('../src/store');
const { createPgStore } = require('../src/pgStore');
const { createApp } = require('../src/app');

const config = loadConfig(process.env);
const store = config.databaseUrl
  ? createPgStore(config.databaseUrl)
  : createJsonStore(config.dataFile);
const app = createApp(config, store);

module.exports = app;
