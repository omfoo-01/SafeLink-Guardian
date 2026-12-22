import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";
import { isIP } from "node:net";

dotenv.config();

const app = express();
const port = Number(process.env.PORT || 8787);
const extensionOrigin = String(process.env.EXTENSION_ORIGIN || "").trim();

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin(origin, callback) {
    // Health checks and local command-line tests may omit Origin.
    if (!origin) return callback(null, true);
    if (origin === extensionOrigin) return callback(null, true);
    if (process.env.NODE_ENV !== "production" &&
        (origin === "http://localhost" || origin.startsWith("http://localhost:") ||
         origin === "http://127.0.0.1" || origin.startsWith("http://127.0.0.1:"))) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed"));
  },
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type"]
}));
app.use(express.json({ limit: "12kb", strict: true }));
app.use("/api/", rateLimit({
  windowMs: 60_000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

const fetchTimeout = 8000;

function validateHttpUrl(value) {
  if (typeof value !== "string" || value.length > 4096) {
    throw new Error("URL must be a string no longer than 4096 characters.");
  }
  let url;
  try { url = new URL(value); } catch { throw new Error("Invalid URL."); }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }
  if (url.username || url.password) throw new Error("URLs containing embedded credentials are not accepted.");
  return url.href;
}

function validateIp(value) {
  if (typeof value !== "string" || value.length > 64 || isIP(value.trim()) === 0) {
    throw new Error("A valid IPv4 or IPv6 address is required.");
  }
  return value.trim();
}

app.get("/api/health", (_req, res) => {
  res.json({
    status: "online",
    service: "SafeLink Guardian API",
    version: "1.0.0",
    capabilities: {
      safeBrowsing: Boolean(process.env.SAFE_BROWSING_API_KEY),
      ipReputation: Boolean(process.env.ABUSEIPDB_API_KEY)
    }
  });
});

app.post("/api/url-check", async (req, res) => {
  let url;
  try { url = validateHttpUrl(req.body?.url); }
  catch (error) { return res.status(400).json({ error: error.message }); }

  const key = process.env.SAFE_BROWSING_API_KEY;
  if (!key) return res.status(503).json({ error: "Google Safe Browsing is not configured on this server." });

  try {
    const endpoint = new URL("https://safebrowsing.googleapis.com/v4/threatMatches:find");
    endpoint.searchParams.set("key", key);
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "safelink-guardian", clientVersion: "2.0.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url }]
        }
      }),
      signal: AbortSignal.timeout(fetchTimeout)
    });
    if (!response.ok) {
      const body = await response.text();
      console.error("Safe Browsing upstream error:", response.status, body.slice(0, 300));
      return res.status(502).json({ error: "Google Safe Browsing could not complete the check." });
    }
    const data = await response.json();
    const matches = Array.isArray(data.matches) ? data.matches : [];
    res.json({
      url,
      confirmedThreat: matches.length > 0,
      threatTypes: [...new Set(matches.map(match => match.threatType).filter(Boolean))],
      platformTypes: [...new Set(matches.map(match => match.platformType).filter(Boolean))],
      checkedAt: new Date().toISOString(),
      provider: "Google Safe Browsing"
    });
  } catch (error) {
    console.error("Safe Browsing request failed:", error.message);
    res.status(502).json({ error: "Google Safe Browsing is temporarily unavailable." });
  }
});

app.post("/api/ip-check", async (req, res) => {
  let ip;
  try { ip = validateIp(req.body?.ip); }
  catch (error) { return res.status(400).json({ error: error.message }); }

  const key = process.env.ABUSEIPDB_API_KEY;
  if (!key) return res.status(503).json({ error: "AbuseIPDB is not configured on this server." });

  try {
    const endpoint = new URL("https://api.abuseipdb.com/api/v2/check");
    endpoint.searchParams.set("ipAddress", ip);
    endpoint.searchParams.set("maxAgeInDays", "30");
    const response = await fetch(endpoint, {
      headers: { Key: key, Accept: "application/json" },
      signal: AbortSignal.timeout(fetchTimeout)
    });
    if (!response.ok) {
      const body = await response.text();
      console.error("AbuseIPDB upstream error:", response.status, body.slice(0, 300));
      return res.status(502).json({ error: "AbuseIPDB could not complete the IP reputation check." });
    }
    const payload = await response.json();
    const data = payload.data || {};
    res.json({
      ipAddress: data.ipAddress,
      abuseConfidenceScore: data.abuseConfidenceScore,
      totalReports: data.totalReports,
      lastReportedAt: data.lastReportedAt,
      countryCode: data.countryCode,
      usageType: data.usageType,
      isp: data.isp,
      checkedAt: new Date().toISOString(),
      provider: "AbuseIPDB"
    });
  } catch (error) {
    console.error("AbuseIPDB request failed:", error.message);
    res.status(502).json({ error: "AbuseIPDB is temporarily unavailable." });
  }
});

app.use((error, _req, res, _next) => {
  if (error?.message === "Origin not allowed") {
    return res.status(403).json({ error: "Origin not allowed." });
  }
  if (error instanceof SyntaxError) return res.status(400).json({ error: "Invalid JSON body." });
  console.error("API error:", error.message);
  res.status(500).json({ error: "Internal server error." });
});

app.listen(port, () => {
  console.log(`SafeLink Guardian API listening on port ${port}`);
});
