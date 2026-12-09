require("dotenv").config();

const crypto = require("crypto");
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET =
  process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");

app.use(cors());
app.use(express.json());

const userSchema = new mongoose.Schema(
  {
    name: { type: String, trim: true },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    password: { type: String, required: true, select: false },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);

function createToken(userId) {
  return jwt.sign({ userId }, JWT_SECRET, { expiresIn: "7d" });
}

function validateCredentials(req, res) {
  const email = typeof req.body.email === "string"
    ? req.body.email.trim().toLowerCase()
    : "";
  const password = typeof req.body.password === "string"
    ? req.body.password
    : "";

  if (!email || !password) {
    res.status(400).json({ message: "Email and password are required" });
    return null;
  }

  return { email, password };
}

app.get("/", (_req, res) => {
  res.json({ message: "Backend is running" });
});

app.post("/api/auth/register", async (req, res) => {
  const credentials = validateCredentials(req, res);
  if (!credentials) return;

  try {
    const existingUser = await User.findOne({ email: credentials.email });
    if (existingUser) {
      return res.status(409).json({ message: "Email is already registered" });
    }

    const password = await bcrypt.hash(credentials.password, 12);
    const user = await User.create({
      name: typeof req.body.name === "string" ? req.body.name.trim() : "",
      email: credentials.email,
      password,
    });

    return res.status(201).json({
      message: "Registration successful",
      token: createToken(user._id),
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (error) {
    console.error("Registration error:", error);
    return res.status(500).json({ message: "Unable to register user" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const credentials = validateCredentials(req, res);
  if (!credentials) return;

  try {
    const user = await User.findOne({ email: credentials.email }).select(
      "+password"
    );
    if (!user) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const passwordMatches = await bcrypt.compare(
      credentials.password,
      user.password
    );
    if (!passwordMatches) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    return res.json({
      message: "Login successful",
      token: createToken(user._id),
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ message: "Unable to log in" });
  }
});

async function startServer() {
  if (!process.env.mongo_db_connection_string) {
    throw new Error(
      "mongo_db_connection_string is missing from Backend/.env"
    );
  }

  await mongoose.connect(process.env.mongo_db_connection_string);
  console.log("Connected to MongoDB");

  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}


const path = require("path");
const fs = require("fs");
const multer = require("multer");

// ---------- Upload setup ----------
const UPLOAD_DIR = path.join(__dirname, "uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024, files: 10 }, // 5MB each, max 10
  fileFilter: (_req, file, cb) => {
    if (!file.mimetype.startsWith("image/")) {
      return cb(new Error("Only image files are allowed"));
    }
    cb(null, true);
  },
});

app.use("/uploads", express.static(UPLOAD_DIR));

// ---------- Item schema ----------
const itemSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    images: {
      type: [String],
      validate: [(arr) => arr.length <= 10, "Maximum 10 images allowed"],
    },
    details: { type: String, trim: true, default: "" },
    isGold: { type: Boolean }, // true = gold, false = silver
    soldRate: { type: Number }, // gold sold rate OR silver sold rate
    actualRate: { type: Number }, // actual gold rate OR actual silver rate
  },
  { timestamps: true }
);

const Item = mongoose.model("Item", itemSchema);

// ---------- Auth middleware ----------
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ message: "Token missing" });

  try {
    req.userId = jwt.verify(token, JWT_SECRET).userId;
    next();
  } catch {
    res.status(401).json({ message: "Invalid or expired token" });
  }
}

// ---------- API 1: Upload ----------
// multipart/form-data: images (up to 10 files), details, and optional metal/rate fields
app.post("/api/items", requireAuth, upload.array("images", 10), async (req, res) => {
  const cleanup = () =>
    (req.files || []).forEach((f) => fs.unlink(f.path, () => {}));

  try {
    const { details = "", isGold, soldRate, actualRate } = req.body;

    if (!req.files || req.files.length === 0) {
      cleanup();
      return res
        .status(400)
        .json({ message: "At least one image is required" });
    }

    const itemData = {
      user: req.userId,
      images: req.files.map((f) => `/uploads/${f.filename}`),
      details,
    };

    if (isGold !== undefined) {
      itemData.isGold = isGold === true || isGold === "true";
    }

    for (const [field, value] of Object.entries({ soldRate, actualRate })) {
      if (value === undefined) continue;
      const rate = Number(value);
      if (!Number.isFinite(rate)) {
        cleanup();
        return res.status(400).json({ message: "Rates must be numbers" });
      }
      itemData[field] = rate;
    }

    const item = await Item.create(itemData);

    res.status(201).json({ message: "Item uploaded", item });
  } catch (error) {
    cleanup();
    console.error("Upload error:", error);
    res.status(500).json({ message: "Unable to upload item" });
  }
});

// ---------- API 2: Fetch ----------
// GET /api/items            -> all items of logged-in user
// GET /api/items?isGold=true -> only gold (false = only silver)
app.get("/api/items", requireAuth, async (req, res) => {
  try {
    const filter = { user: req.userId };
    if (req.query.isGold !== undefined) {
      filter.isGold = req.query.isGold === "true";
    }

    const items = await Item.find(filter).sort({ createdAt: -1 });
    res.json({ count: items.length, items });
  } catch (error) {
    console.error("Fetch error:", error);
    res.status(500).json({ message: "Unable to fetch items" });
  }
});

app.delete("/api/items/:itemId", requireAuth, async (req, res) => {
  if (!mongoose.Types.ObjectId.isValid(req.params.itemId)) {
    return res.status(400).json({ message: "Invalid item ID" });
  }

  try {
    const item = await Item.findOneAndDelete({
      _id: req.params.itemId,
      user: req.userId,
    });
    if (!item) return res.status(404).json({ message: "Item not found" });

    const cleanupResults = await Promise.allSettled(
      item.images.map(async (imagePath) => {
        const filename = path.basename(imagePath);
        if (!filename || filename === "." || filename === "..") {
          throw new Error("Invalid stored image path");
        }

        try {
          await fs.promises.unlink(path.join(UPLOAD_DIR, filename));
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
        }
      })
    );
    const cleanupWarning = cleanupResults.some((result) => result.status === "rejected");
    if (cleanupWarning) {
      console.error("Unable to remove one or more images for item:", item._id);
    }

    return res.json({ message: "Item deleted", cleanupWarning });
  } catch (error) {
    console.error("Delete item error:", error);
    return res.status(500).json({ message: "Unable to delete item" });
  }
});

// ---------- Public storefront gallery ----------
app.get("/api/gallery", async (_req, res) => {
  try {
    const items = await Item.find({ images: { $exists: true, $ne: [] } })
      .select("images details isGold soldRate actualRate createdAt")
      .sort({ createdAt: -1 })
      .lean();
    return res.json({ count: items.length, items });
  } catch (error) {
    console.error("Gallery fetch error:", error);
    return res.status(500).json({ message: "Unable to fetch gallery items" });
  }
});

// ---------- Multer error handler (place after all routes) ----------
app.use((err, _req, res, next) => {
  if (err instanceof multer.MulterError) {
    const message =
      err.code === "LIMIT_UNEXPECTED_FILE"
        ? "Maximum 10 images allowed"
        : err.message;
    return res.status(400).json({ message });
  }
  if (err) return res.status(400).json({ message: err.message });
  next();
});



startServer().catch((error) => {
  console.error("Unable to start server:", error.message);
  process.exit(1);
});