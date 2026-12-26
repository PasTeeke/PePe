import { prisma } from "../src/db.js";
import { env } from "../src/env.js";
import { assertAdminPassword, PUBLISHED_PASSWORDS } from "../src/check-secrets.js";
import { checkPassword, hashPassword } from "../src/auth/index.js";

const DEFAULT_SOURCES = [
  { kind: "rss", name: "Bellingcat", url: "https://www.bellingcat.com/feed/" },
  { kind: "rss", name: "OSINT Curious", url: "https://osintcurio.us/feed/" },
  { kind: "rss", name: "Nixintel", url: "https://nixintel.info/feed/" },
  { kind: "rss", name: "OSINT Combine", url: "https://www.osintcombine.com/blog-feed.xml" },
  { kind: "rss", name: "Sector035 (Week in OSINT)", url: "https://sector035.nl/rss.xml" },
  { kind: "reddit", name: "r/OSINT", url: "OSINT" },
  { kind: "reddit", name: "r/privacy", url: "privacy" },
];

async function main() {
  const email = env.SEED_ADMIN_EMAIL.toLowerCase();
  const admin = await prisma.user.findUnique({ where: { email } });
  if (!admin) {
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    await prisma.user.create({ data: { email, password: await hashPassword(env.SEED_ADMIN_PASSWORD), name: "Administrateur", role: "admin" } });
    console.log(`[seed] compte admin créé : ${email}`);
  } else if ((await Promise.all(PUBLISHED_PASSWORDS.map((p) => checkPassword(p, admin.password)))).some(Boolean)) {
    // Installation antérieure : un mot de passe d'exemple encore en base est remplacé par celui de .env.
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    await prisma.user.update({ where: { id: admin.id }, data: { password: await hashPassword(env.SEED_ADMIN_PASSWORD) } });
    console.log(`[seed] mot de passe d'exemple remplacé pour ${email}`);
  }
  if ((await prisma.source.count()) === 0) {
    for (const s of DEFAULT_SOURCES) await prisma.source.create({ data: s }).catch(() => {});
    console.log(`[seed] ${DEFAULT_SOURCES.length} sources OSINT par défaut ajoutées`);
  }
}
main().catch((e) => { console.error("[seed]", e); process.exit(1); }).finally(() => prisma.$disconnect());
