import { execFileSync } from "node:child_process";
import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { DB } from "../playwright.config";

export const PASSWORD = "correct-horse-battery-1";
let counter = 0;
export const uniqueEmail = () => `e2e-${Date.now().toString(36)}-${counter++}@example.test`;

/** A fresh browser context that presents its own client IP, so per-IP throttles never leak between tests. */
export async function newClient(browser: Browser): Promise<{ ctx: BrowserContext; page: Page; csp: string[] }> {
  const ip = `10.${(counter++ >> 8) & 255}.${counter & 255}.${Math.floor(Math.random() * 250) + 1}`;
  const ctx = await browser.newContext({ extraHTTPHeaders: { "X-Forwarded-For": ip } });
  const page = await ctx.newPage();
  const csp: string[] = [];
  page.on("console", (m) => { if (/content security policy/i.test(m.text())) csp.push(m.text().slice(0, 200)); });
  return { ctx, page, csp };
}

export async function register(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto("/register");
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.click("button[type=submit]");
  await expect(page.getByText("Check your email")).toBeVisible();
}

/** Registration answers identically for every address, so the dev link is the only way to reach the confirmation page. */
export async function confirmEmail(page: Page, password = PASSWORD): Promise<void> {
  await page.getByRole("link", { name: /open the confirmation link/i }).click();
  await page.fill("#pw", password);
  await page.click("button[type=submit]");
  await expect(page.getByText("Email confirmed.")).toBeVisible();
}

export async function signIn(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto("/login");
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.click("button[type=submit]");
}

export async function signUpAndIn(page: Page, email = uniqueEmail()): Promise<string> {
  await register(page, email);
  await confirmEmail(page);
  await signIn(page, email);
  await page.waitForURL("**/");
  return email;
}

export function expireSessions(mode: "idle" | "absolute"): number {
  return Number(execFileSync("python", ["support/expire_sessions.py", DB, mode], { encoding: "utf8" }).trim());
}
