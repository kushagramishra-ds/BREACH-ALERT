import { expect, test } from "@playwright/test";
import { PASSWORD, confirmEmail, expireSessions, newClient, register, signIn, signUpAndIn, uniqueEmail } from "./helpers";

const signOut = (page: import("@playwright/test").Page) => page.getByRole("button", { name: "Sign out" }).first();

test("register -> confirm email (password set at confirmation) -> sign in -> sign out", async ({ browser }) => {
  const { ctx, page, csp } = await newClient(browser);
  const email = uniqueEmail();
  await register(page, email);
  await page.goto("/login");
  await signIn(page, email);                                        // not confirmed yet: refused, with a way forward
  await expect(page.locator("[data-slot=alert][role=alert]")).toContainText(/confirm/i);
  await page.goto("/register");                                     // go back through the dev link
  await register(page, email);
  await confirmEmail(page);
  await signIn(page, email);
  await page.waitForURL("**/");
  await expect(page.getByText("Exposures over time")).toBeVisible();
  await signOut(page).click();
  await page.waitForURL("**/login**");
  await page.goto("/");                                             // the dashboard is no longer reachable
  await page.waitForURL("**/login**");
  expect(csp, "CSP violations").toEqual([]);
  await ctx.close();
});

test("the confirmation link works once only", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  await register(page, uniqueEmail());
  const href = await page.getByRole("link", { name: /open the confirmation link/i }).getAttribute("href");
  await confirmEmail(page);
  await page.goto(href!);
  await page.fill("#pw", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page.getByText(/invalid or has expired/i)).toBeVisible();
  await ctx.close();
});

test("a duplicate registration looks identical and never reveals the account", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  const email = await signUpAndIn(page);
  await signOut(page).click();
  await page.waitForURL("**/login**");
  await register(page, email, "another-long-password-9");           // same visible outcome as a new address
  await expect(page.getByText(/If this address can be used/i)).toBeVisible();
  await ctx.close();
});

test("wrong password and unknown email give the same message", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  const email = await signUpAndIn(page);
  await signOut(page).click();
  await page.waitForURL("**/login**");
  await signIn(page, email, "wrong-password-123");
  const known = await page.locator("[data-slot=alert][role=alert]").innerText();
  await signIn(page, uniqueEmail(), "wrong-password-123");
  const unknown = await page.locator("[data-slot=alert][role=alert]").innerText();
  expect(known).toBe(unknown);
  expect(known).toMatch(/invalid email or password/i);
  await ctx.close();
});

test("repeated wrong passwords lock the account for this client, even for the right password", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  const email = await signUpAndIn(page);
  await signOut(page).click();
  await page.waitForURL("**/login**");
  for (let i = 0; i < 6; i++) {
    await signIn(page, email, `wrong-password-${i}x`);
    await expect(page.locator("[data-slot=alert][role=alert]")).toBeVisible();   // let each attempt finish before the next navigation
  }
  await expect(page.locator("[data-slot=alert][role=alert]")).toContainText(/too many|try again/i);
  await signIn(page, email);                                        // correct password is refused while locked
  await expect(page.locator("[data-slot=alert][role=alert]")).toContainText(/too many|try again/i);
  await expect(page).toHaveURL(/\/login/);
  // a different client address is not locked out by this one (no cross-user denial of service)
  const other = await newClient(browser);
  await signIn(other.page, email);
  await other.page.waitForURL("**/");
  await other.ctx.close();
  await ctx.close();
});

test("password reset: single use, revokes other sessions, old password stops working", async ({ browser }) => {
  const a = await newClient(browser);
  const email = await signUpAndIn(a.page);
  const b = await newClient(browser);
  await b.page.goto("/forgot-password");
  await b.page.fill("#email", email);
  await b.page.click("button[type=submit]");
  const href = await b.page.getByRole("link", { name: /open the reset link/i }).getAttribute("href");
  await b.page.goto(href!);
  await b.page.fill("#pw", "brand-new-passphrase-77");
  await b.page.click("button[type=submit]");
  await expect(b.page.getByText("Password changed.")).toBeVisible();
  await b.page.goto(href!);                                          // reuse
  await b.page.fill("#pw", "yet-another-passphrase-88");
  await b.page.click("button[type=submit]");
  await expect(b.page.locator("[data-slot=alert][role=alert]")).toBeVisible();
  await a.page.reload();                                             // the session that existed before the reset is dead
  await a.page.waitForURL("**/login**");
  await signIn(b.page, email, PASSWORD);
  await expect(b.page.locator("[data-slot=alert][role=alert]")).toContainText(/invalid email or password/i);
  await signIn(b.page, email, "brand-new-passphrase-77");
  await b.page.waitForURL("**/");
  await a.ctx.close(); await b.ctx.close();
});

test("forgot-password answers the same for unknown and known addresses", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  const known = await signUpAndIn(page);
  const text = async (email: string) => {
    const p = await ctx.newPage();
    await p.goto("/forgot-password");
    await p.fill("#email", email);
    await p.click("button[type=submit]");
    await expect(p.getByRole("status")).toBeVisible();
    const t = (await p.getByRole("status").innerText()).replace(/Development:.*/s, "").trim();
    await p.close();
    return t;
  };
  expect(await text(known)).toBe(await text(uniqueEmail()));
  await ctx.close();
});

test("sessions expire: idle timeout and absolute lifetime", async ({ browser }) => {
  for (const mode of ["idle", "absolute"] as const) {
    const { ctx, page } = await newClient(browser);
    await signUpAndIn(page);
    expect(expireSessions(mode)).toBeGreaterThan(0);
    await page.reload();
    await page.waitForURL("**/login**");
    await ctx.close();
  }
});

test("a copied session cookie is useless after sign-out", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  await signUpAndIn(page);
  const stolen = (await ctx.cookies()).filter((c) => c.name === "ba_session");
  expect(stolen).toHaveLength(1);
  await signOut(page).click();
  await page.waitForURL("**/login**");
  const thief = await newClient(browser);
  await thief.ctx.addCookies(stolen);
  const r = await thief.page.request.get("/api/v1/auth/me");
  expect(r.status()).toBe(401);
  await thief.page.goto("/");
  await thief.page.waitForURL("**/login**");
  await thief.ctx.close(); await ctx.close();
});

test("cookies: session is HttpOnly and invisible to scripts; CSRF is enforced on state changes", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  await signUpAndIn(page);
  const cookies = await ctx.cookies();
  const sess = cookies.find((c) => c.name === "ba_session")!;
  expect(sess).toMatchObject({ httpOnly: true, sameSite: "Lax", path: "/" });
  expect(await page.evaluate(() => document.cookie)).not.toContain("ba_session");
  const status = await page.evaluate(async () => (await fetch("/api/v1/auth/logout", { method: "POST" })).status);
  expect(status).toBe(403);                                          // cookie alone cannot change state: no X-CSRF-Token
  expect((await page.request.get("/api/v1/auth/me")).status()).toBe(200);   // and the session survived
  await ctx.close();
});

test("validation and error handling are shown, not crashed", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  await page.goto("/register");
  await page.fill("#email", uniqueEmail());
  await page.fill("#password", "short");
  await page.click("button[type=submit]");
  await expect(page.locator("[data-slot=alert][role=alert]")).toContainText(/at least 12/i);
  const email = uniqueEmail();                                       // password containing the email's name part
  await register(page, email);
  await page.getByRole("link", { name: /open the confirmation link/i }).click();
  await page.fill("#pw", `${email.split("@")[0]}-12345`);
  await page.click("button[type=submit]");
  await expect(page.locator("[data-slot=alert][role=alert]")).toBeVisible();
  // API unreachable -> a readable error, page still usable
  await page.goto("/login");
  await page.route("**/api/v1/auth/login", (r) => r.abort());
  await page.fill("#email", email);
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page.locator("[data-slot=alert][role=alert]")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
  await ctx.close();
});

test("open redirects are refused after sign-in", async ({ browser }) => {
  const { ctx, page } = await newClient(browser);
  const email = uniqueEmail();
  await register(page, email);
  await confirmEmail(page);
  await page.goto("/login?next=//evil.example/phish");
  await page.fill("#email", email);
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await page.waitForURL("**/");
  expect(new URL(page.url()).host).toBe("127.0.0.1:3000");
  await ctx.close();
});

test("token pages send no Referer, are not cached, and every page has the security headers", async ({ request }) => {
  for (const path of ["/verify-email?token=x", "/reset-password?token=x"]) {
    const r = await request.get(path);
    expect(r.headers()["referrer-policy"]).toBe("no-referrer");
    expect(r.headers()["cache-control"]).toContain("no-store");
  }
  const r = await request.get("/login");
  const h = r.headers();
  expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["x-powered-by"]).toBeUndefined();
  const api = await request.get("/api/v1/auth/me");
  expect(api.headers()["cache-control"]).toBe("no-store");
  expect(api.headers()["content-security-policy"]).toContain("default-src 'none'");
});

test("every signed-in page renders under the CSP with no violations or script errors", async ({ browser }) => {
  const { ctx, page, csp } = await newClient(browser);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message.slice(0, 160)));
  await signUpAndIn(page);
  for (const path of ["/", "/watches", "/exposures", "/settings"]) {
    await page.goto(path);
    await expect(page).toHaveURL(new RegExp(`${path === "/" ? "/$" : path}`));
    await page.waitForLoadState("networkidle");
  }
  expect(csp, "CSP violations").toEqual([]);
  expect(errors).toEqual([]);
  await ctx.close();
});
