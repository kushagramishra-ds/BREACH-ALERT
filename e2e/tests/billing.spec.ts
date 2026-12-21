import { expect, test } from "@playwright/test";
import { newClient, signUpAndIn } from "./helpers";

test("sandbox upgrade: declined card changes nothing, successful payment upgrades via the signed webhook, cancel downgrades", async ({ browser }) => {
  const { ctx, page, csp } = await newClient(browser);
  await signUpAndIn(page);
  await page.goto("/billing");
  await expect(page.getByText("Sandbox mode.")).toBeVisible();
  await expect(page.getByText(/Your plan:/)).toContainText("free");

  await page.getByRole("button", { name: "Upgrade to Family" }).click();
  await page.waitForURL("**/billing/mock-checkout?session=cs_mock_*");
  await page.getByRole("button", { name: /Simulate a declined card/ }).click();
  await expect(page.locator("[data-slot=alert][role=alert]")).toContainText(/declined/i);
  expect((await page.request.get("/api/v1/billing")).ok()).toBeTruthy();
  expect((await (await page.request.get("/api/v1/billing")).json()).plan).toBe("free");

  await page.goto("/billing");
  await page.getByRole("button", { name: "Upgrade to Family" }).click();      // a fresh session after the failed one
  await page.getByRole("button", { name: /Pay \(test card/ }).click();
  await page.waitForURL("**/billing?checkout=success");
  await expect(page.getByText(/Your plan:/)).toContainText("family");
  await expect(page.getByText("active", { exact: false }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Upgrade to Family" })).toHaveCount(0);   // cannot pay twice

  const again = await page.evaluate(async () => {
    const csrf = document.cookie.match(/ba_csrf=([^;]+)/)![1];
    return (await fetch("/api/v1/billing/checkout", { method: "POST", headers: { "X-CSRF-Token": csrf } })).status;
  });
  expect(again).toBe(409);

  await page.getByRole("button", { name: "Cancel subscription" }).click();
  await expect(page.getByText("Your subscription was cancelled.")).toBeVisible();
  await expect(page.getByText(/Your plan:/)).toContainText("free");
  expect(csp).toEqual([]);
  await ctx.close();
});

test("the billing webhook rejects unsigned and forged requests", async ({ request }) => {
  const forged = JSON.stringify({ id: "evt_x", type: "checkout.session.completed", created: Math.floor(Date.now() / 1000),
    data: { object: { id: "cs_mock_x", client_reference_id: "u", payment_status: "paid" } } });
  expect((await request.post("/api/v1/billing/webhook", { data: forged, headers: { "content-type": "application/json" } })).status()).toBe(400);
  const bad = await request.post("/api/v1/billing/webhook", {
    data: forged, headers: { "content-type": "application/json", "stripe-signature": `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}` } });
  expect(bad.status()).toBe(400);
});

test("Family: SMS number needs a confirmed code; Free plan cannot add one", async ({ browser }) => {
  const { ctx, page, csp } = await newClient(browser);
  await signUpAndIn(page);
  await page.goto("/settings");
  await expect(page.getByText("SMS alerts are part of the Family plan.")).toBeVisible();
  await page.goto("/billing");
  await page.getByRole("button", { name: "Upgrade to Family" }).click();
  await page.getByRole("button", { name: /Pay \(test card/ }).click();
  await page.waitForURL("**/billing?checkout=success");

  await page.goto("/settings");
  await page.fill("#phone", "+14155550123");
  await page.getByRole("button", { name: "Send code" }).click();
  await expect(page.getByText(/We texted a 6-digit code/)).toBeVisible();
  const dev = (await page.getByText(/Development: code is/).innerText()).match(/(\d{6})/)![1];
  const wrong = dev === "000000" ? "111111" : "000000";
  await page.fill("#phone-code", wrong);
  await page.getByRole("button", { name: "Confirm number" }).click();
  await expect(page.getByText("That code is not correct.")).toBeVisible();
  await page.fill("#phone-code", dev);
  await page.getByRole("button", { name: "Confirm number" }).click();
  await expect(page.getByText("Phone number confirmed.")).toBeVisible();
  await expect(page.getByText("(confirmed)")).toBeVisible();
  await expect(page.getByText("+14155550123")).toHaveCount(0);                  // only a masked number is ever shown
  await page.getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Phone number removed.")).toBeVisible();
  expect(csp).toEqual([]);
  await ctx.close();
});
