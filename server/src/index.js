import { app } from './app.js';

// Entry point: start the HTTP server. Render and Railway set PORT; 4000 is the local default.
const port = Number(process.env.PORT) || 4000;

app.listen(port, () => {
  console.log(`LaunchCheck API listening on port ${port}`);
});
