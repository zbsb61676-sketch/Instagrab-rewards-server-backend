const { loadConfig } = require('./config');
const { createJsonStore } = require('./store');
const { createPgStore } = require('./pgStore');
const { createApp } = require('./app');

const config = loadConfig(process.env);
const store = config.databaseUrl
  ? createPgStore(config.databaseUrl)
  : createJsonStore(config.dataFile);
const app = createApp(config, store);

app.listen(config.port, () => {
  console.log(
    `[instagrab-rewards-server] listening on port ${config.port} (${config.nodeEnv}, storage=${store.kind || 'json'})`
  );
});
