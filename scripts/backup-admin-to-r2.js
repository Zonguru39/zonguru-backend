"use strict";

/*
 * Sweet VIP Channel Admin MongoDB backup to private Cloudflare R2.
 * Runs as a separate Render Cron Job; does not run inside the live web server.
 * Each collection is exported as Extended JSON Lines, preserving BSON types.
 * Archive is encrypted with AES-256-GCM before upload.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { pipeline } = require("node:stream/promises");
const { createReadStream, createWriteStream } = require("node:fs");
const { gzip } = require("node:zlib");
const mongoose = require("mongoose");
const { EJSON } = require("bson");
const tar = require("tar");
const { S3Client, PutObjectCommand, HeadObjectCommand } = require("@aws-sdk/client-s3");

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error("Missing required environment variable: " + name);
  return value;
}

function safeName(value) {
  return String(value).replace(/[^a-zA-Z0-9_.-]/g, "_");
}

async function main() {
  const mongoUrl = required("ADMIN_MONGO_URL");
  const accountId = required("R2_ACCOUNT_ID");
  const accessKeyId = required("R2_ACCESS_KEY_ID");
  const secretAccessKey = required("R2_SECRET_ACCESS_KEY");
  const bucket = process.env.R2_BUCKET || "sweet-platform-disaster-backups";
  const keyText = required("BACKUP_ENCRYPTION_KEY_BASE64");
  const encryptionKey = Buffer.from(keyText, "base64");
  if (encryptionKey.length !== 32) throw new Error("BACKUP_ENCRYPTION_KEY_BASE64 must decode to exactly 32 bytes");

  const endpoint = process.env.R2_ENDPOINT || `https://${accountId}.r2.cloudflarestorage.com`;
  const prefix = (process.env.BACKUP_PREFIX || "sweet-admin").replace(/^\/+|\/+$/g, "");
  const now = new Date();
  const stamp = now.toISOString().replace(/[:.]/g, "-");
  const backupId = `admin-mongo-${stamp}`;
  const workDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "sweet-r2-backup-"));
  const dataDir = path.join(workDir, "data");
  await fs.promises.mkdir(dataDir, { recursive: true });
  const archivePath = path.join(workDir, backupId + ".tar.gz");
  const encryptedPath = archivePath + ".enc";
  let connected = false;

  try {
    await mongoose.connect(mongoUrl, { serverSelectionTimeoutMS: 30000 });
    connected = true;
    const db = mongoose.connection.db;
    const collections = await db.listCollections({}, { nameOnly: false }).toArray();
    const manifest = {
      format: "sweet-mongodb-ejsonl-v1",
      backupId,
      createdAt: now.toISOString(),
      databaseName: db.databaseName,
      collectionCount: collections.length,
      collections: []
    };

    for (const info of collections) {
      const name = info.name;
      if (name.startsWith("system.")) continue;
      const collection = db.collection(name);
      const indexes = await collection.indexes().catch(() => []);
      const fileName = safeName(name) + ".ejsonl";
      const output = createWriteStream(path.join(dataDir, fileName), { flags: "wx" });
      let count = 0;
      try {
        const cursor = collection.find({}, { noCursorTimeout: true, batchSize: 500 });
        for await (const document of cursor) {
          if (!output.write(EJSON.stringify(document, { relaxed: false }) + "\n")) {
            await new Promise((resolve, reject) => {
              output.once("drain", resolve);
              output.once("error", reject);
            });
          }
          count++;
        }
      } finally {
        await new Promise((resolve, reject) => {
          output.end(resolve);
          output.once("error", reject);
        });
      }
      manifest.collections.push({
        name,
        file: "data/" + fileName,
        documents: count,
        options: info.options || {},
        indexes
      });
      console.log("[backup] exported", name, count);
    }

    await fs.promises.writeFile(
      path.join(workDir, "manifest.json"),
      JSON.stringify(manifest, null, 2),
      { flag: "wx", mode: 0o600 }
    );
    await tar.c({ gzip: true, file: archivePath, cwd: workDir, portable: true }, ["manifest.json", "data"]);

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);
    const tagPath = path.join(workDir, "encryption.json");
    const hash = crypto.createHash("sha256");
    const encryptedOut = createWriteStream(encryptedPath, { flags: "wx", mode: 0o600 });
    const hashAndWrite = new (require("node:stream").Transform)({
      transform(chunk, encoding, callback) {
        hash.update(chunk);
        callback(null, chunk);
      }
    });
    await pipeline(createReadStream(archivePath), cipher, hashAndWrite, encryptedOut);
    const authTag = cipher.getAuthTag();
    const encryptedSha256 = hash.digest("hex");
    await fs.promises.writeFile(tagPath, JSON.stringify({
      algorithm: "aes-256-gcm",
      iv: iv.toString("base64"),
      authTag: authTag.toString("base64"),
      keyEncoding: "base64",
      encryptedSha256
    }, null, 2), { mode: 0o600 });

    const client = new S3Client({
      region: "auto",
      endpoint,
      credentials: { accessKeyId, secretAccessKey },
      forcePathStyle: true
    });
    const baseKey = `${prefix}/database/${now.getUTCFullYear()}/${String(now.getUTCMonth()+1).padStart(2,"0")}/${backupId}`;
    const archiveKey = baseKey + ".tar.gz.enc";
    const metadataKey = baseKey + ".encryption.json";
    const { Upload } = require("@aws-sdk/lib-storage");
    await new Upload({
      client,
      params: {
        Bucket: bucket,
        Key: archiveKey,
        Body: createReadStream(encryptedPath),
        ContentType: "application/octet-stream",
        Metadata: { backupid: backupId, sha256: encryptedSha256, encrypted: "aes-256-gcm" }
      },
      leavePartsOnError: false
    }).done();
    await client.send(new PutObjectCommand({
      Bucket: bucket,
      Key: metadataKey,
      Body: await fs.promises.readFile(tagPath),
      ContentType: "application/json",
      Metadata: { backupid: backupId, archivekey: archiveKey }
    }));
    const head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: archiveKey }));
    const expectedSize = (await fs.promises.stat(encryptedPath)).size;
    if (Number(head.ContentLength) !== expectedSize) throw new Error("R2 verification failed: uploaded size does not match local archive");
    if (head.Metadata?.sha256 !== encryptedSha256) throw new Error("R2 verification failed: checksum metadata mismatch");

    console.log(JSON.stringify({
      success: true,
      backupId,
      bucket,
      archiveKey,
      metadataKey,
      collections: manifest.collectionCount,
      documents: manifest.collections.reduce((sum, item) => sum + item.documents, 0),
      bytes: expectedSize,
      sha256: encryptedSha256,
      verified: true
    }));
  } finally {
    if (connected) await mongoose.disconnect().catch(() => {});
    await fs.promises.rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch(error => {
  console.error("[backup] FAILED:", error && error.message ? error.message : error);
  process.exitCode = 1;
});
