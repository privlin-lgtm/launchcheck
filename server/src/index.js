import { app } from './app.js';
import { ai } from './summary.js';

// Entry point: start the HTTP server. Render and Railway set PORT; 4000 is the local default.
const port = Number(process.env.PORT) || 4000;

// Scans work without the AI key, so the server still starts; this line is how a missing key is noticed.
if (!ai.client) console.warn('ANTHROPIC_API_KEY is not set: no AI summaries, the page shows its fallback text.');

app.listen(port, () => {
  console.log(`LaunchCheck API listening on port ${port}`);
});
