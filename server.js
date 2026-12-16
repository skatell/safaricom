const express = require("express");
const crypto = require("crypto");
const path = require("path");
const rateLimit = require("express-rate-limit");

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "30kb" }));

const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";
const transactions = new Map(); // Sandbox prototype only: memory resets on restart.

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}

// Protect the dashboard and payment initiation with HTTP Basic Auth.
// The Safaricom callback is intentionally excluded from this protection.
app.use((req, res, next) => {
  if (req.path.startsWith("/api/mpesa/callback/") || req.path === "/health") return next();

  const username = process.env.DASHBOARD_USER;
  const password = process.env.DASHBOARD_PASSWORD;
  if (!username || !password) {
    return res.status(503).send("Dashboard credentials are not configured.");
  }

  const header = req.headers.authorization || "";
  const [scheme, encoded] = header.split(" ");
  if (scheme !== "Basic" || !encoded) {
    res.set("WWW-Authenticate", 'Basic realm="SmartShop Payments"');
    return res.status(401).send("Authentication required.");
  }

  let supplied;
  try { supplied = Buffer.from(encoded, "base64").toString("utf8"); }
  catch { return res.status(401).send("Invalid credentials."); }

  const separator = supplied.indexOf(":");
  const suppliedUser = supplied.slice(0, separator);
  const suppliedPass = supplied.slice(separator + 1);
  const safeEqual = (a, b) => {
    const aa = Buffer.from(String(a));
    const bb = Buffer.from(String(b));
    return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
  };

  if (separator < 0 || !safeEqual(suppliedUser, username) || !safeEqual(suppliedPass, password)) {
    res.set("WWW-Authenticate", 'Basic realm="SmartShop Payments"');
    return res.status(401).send("Invalid credentials.");
  }
  next();
});

app.use(express.static(path.join(__dirname, "public"), { index: "index.html" }));
app.get("/health", (_req, res) => res.json({ ok: true }));

const limiter = rateLimit({ windowMs: 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function normalizePhone(input) {
  const digits = String(input || "").replace(/[^\d]/g, "");
  if (/^0[17]\d{8}$/.test(digits)) return "254" + digits.slice(1);
  if (/^254[17]\d{8}$/.test(digits)) return digits;
  if (/^[17]\d{8}$/.test(digits)) return "254" + digits;
  throw new Error("Enter a valid Kenyan Safaricom-format number, e.g. 0712345678.");
}

function timestamp() {
  const d = new Date();
  return d.getFullYear() +
    String(d.getMonth() + 1).padStart(2, "0") +
    String(d.getDate()).padStart(2, "0") +
    String(d.getHours()).padStart(2, "0") +
    String(d.getMinutes()).padStart(2, "0") +
    String(d.getSeconds()).padStart(2, "0");
}

async function getAccessToken() {
  const key = required("DARAJA_CONSUMER_KEY");
  const secret = required("DARAJA_CONSUMER_SECRET");
  const auth = Buffer.from(`${key}:${secret}`).toString("base64");
  const base = process.env.DARAJA_BASE_URL || "https://sandbox.safaricom.co.ke";
  const response = await fetch(`${base}/oauth/v1/generate?grant_type=client_credentials`, {
    headers: { Authorization: `Basic ${auth}` }
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) {
    throw new Error(data.errorMessage || "Could not obtain Daraja access token.");
  }
  return data.access_token;
}

app.post("/api/mpesa/stkpush", limiter, async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const amount = Number(req.body.amount);
    const method = req.body.method;

    if (!Number.isInteger(amount) || amount < 1 || amount > 250000) {
      return res.status(400).json({ error: "Amount must be a whole number between KSh 1 and KSh 250,000." });
    }
    if (!["till", "paybill"].includes(method)) {
      return res.status(400).json({ error: "Choose Till or Paybill." });
    }

    const shortcode = method === "till"
      ? required("DARAJA_TILL_SHORTCODE")
      : required("DARAJA_PAYBILL_SHORTCODE");
    const passkey = method === "till"
      ? required("DARAJA_TILL_PASSKEY")
      : required("DARAJA_PAYBILL_PASSKEY");

    const accountReference = (process.env.PAYBILL_ACCOUNT_REFERENCE || "SHOP").slice(0, 12);
    const txTimestamp = timestamp();
    const password = Buffer.from(`${shortcode}${passkey}${txTimestamp}`).toString("base64");
    const token = await getAccessToken();
    const base = process.env.DARAJA_BASE_URL || "https://sandbox.safaricom.co.ke";
    const callbackToken = required("CALLBACK_TOKEN");
    const callbackUrl = `${required("PUBLIC_BASE_URL").replace(/\/$/, "")}/api/mpesa/callback/${callbackToken}`;

    const payload = {
      BusinessShortCode: shortcode,
      Password: password,
      Timestamp: txTimestamp,
      TransactionType: method === "till" ? "CustomerBuyGoodsOnline" : "CustomerPayBillOnline",
      Amount: amount,
      PartyA: phone,
      PartyB: shortcode,
      PhoneNumber: phone,
      CallBackURL: callbackUrl,
      AccountReference: method === "paybill" ? accountReference : "SHOP",
      TransactionDesc: "Shop payment"
    };

    const response = await fetch(`${base}/mpesa/stkpush/v1/processrequest`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await response.json();

    if (!response.ok || data.ResponseCode !== "0") {
      return res.status(502).json({ error: data.errorMessage || data.ResponseDescription || "Safaricom did not accept the STK request." });
    }

    transactions.set(data.CheckoutRequestID, {
      checkoutRequestId: data.CheckoutRequestID,
      merchantRequestId: data.MerchantRequestID,
      phone,
      amount,
      method,
      status: "PENDING",
      createdAt: new Date().toISOString()
    });

    res.json({
      ok: true,
      message: data.CustomerMessage || "Payment prompt sent. Ask the customer to check their phone.",
      checkoutRequestId: data.CheckoutRequestID
    });
  } catch (error) {
    console.error("STK request error:", error.message);
    res.status(400).json({ error: isProduction ? "Payment request could not be created. Check configuration and try again." : error.message });
  }
});

app.post("/api/mpesa/callback/:token", (req, res) => {
  if (!process.env.CALLBACK_TOKEN || req.params.token !== process.env.CALLBACK_TOKEN) {
    return res.status(404).json({ ResultCode: 1, ResultDesc: "Not found" });
  }

  try {
    const callback = req.body?.Body?.stkCallback;
    if (callback) {
      const record = transactions.get(callback.CheckoutRequestID);
      if (record) {
        record.status = Number(callback.ResultCode) === 0 ? "PAID" : "FAILED";
        record.resultCode = callback.ResultCode;
        record.resultDescription = callback.ResultDesc;
        record.completedAt = new Date().toISOString();

        const items = callback.CallbackMetadata?.Item || [];
        for (const item of items) {
          if (item.Name === "MpesaReceiptNumber") record.mpesaReceipt = item.Value;
          if (item.Name === "Amount") record.confirmedAmount = item.Value;
          if (item.Name === "PhoneNumber") record.confirmedPhone = item.Value;
        }
        transactions.set(callback.CheckoutRequestID, record);
      }
    }
  } catch (error) {
    console.error("Callback parsing error:", error.message);
  }

  // Acknowledge callback receipt. Reconcile payments before treating them as final.
  res.json({ ResultCode: 0, ResultDesc: "Accepted" });
});

app.get("/api/mpesa/status/:id", (req, res) => {
  const record = transactions.get(req.params.id);
  if (!record) return res.status(404).json({ error: "Transaction not found in this running session." });
  res.json(record);
});

app.listen(PORT, () => console.log(`SmartShop STK Push listening on ${PORT}`));
