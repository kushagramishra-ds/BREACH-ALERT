import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockFetch, problem } from "./helpers";

const nav = vi.hoisted(() => ({ params: new URLSearchParams(), path: "/" }));
vi.mock("next/navigation", () => ({ useSearchParams: () => nav.params, usePathname: () => nav.path }));
vi.mock("next/link", () => ({ default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => <a href={href} {...p}>{children}</a> }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), hardNavigate: vi.fn() }));

import { AppShell } from "@/components/app-shell";
import { AuthForm } from "@/components/auth-form";
import { ForgotPasswordForm, ResetPasswordForm, VerifyEmail } from "@/components/reset-forms";
import { ApiError, api, hardNavigate } from "@/lib/api";

const PW = "correct-horse-battery-1";
beforeEach(() => { nav.params = new URLSearchParams(); nav.path = "/"; vi.mocked(hardNavigate).mockClear(); });
afterEach(() => { vi.unstubAllGlobals(); document.cookie = "ba_csrf=; max-age=0"; });

async function fill(email: string, password: string, button: RegExp) {
  const u = userEvent.setup();
  await u.type(screen.getByLabelText(/email/i), email);
  await u.type(screen.getByLabelText(/password/i), password);
  await u.click(screen.getByRole("button", { name: button }));
}

describe("api client", () => {
  it("sends the CSRF cookie as a header, same-origin, with no body content-type when there is no body", async () => {
    document.cookie = "ba_csrf=tok%2B123";
    const calls = mockFetch({ status: 204 });
    await api("/auth/logout", { method: "POST" });
    expect(calls[0]).toMatchObject({ url: "/api/v1/auth/logout", method: "POST" });
    expect(calls[0].headers["X-CSRF-Token"]).toBe("tok+123");
    expect(calls[0].headers["Content-Type"]).toBeUndefined();
  });

  it("turns problem responses into ApiError with status and kind", async () => {
    mockFetch(problem(429, "Too many attempts. Try again in 15 minute(s).", "rate-limited"));
    const err = await api("/auth/login", { method: "POST", body: {} }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 429, kind: "rate-limited", message: expect.stringContaining("15 minute") });
  });
});

describe("registration", () => {
  it("rejects short passwords locally without calling the API", async () => {
    const calls = mockFetch();
    render(<AuthForm mode="register" />);
    await fill("a@example.test", "short", /create account/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 12/i);
    expect(calls).toHaveLength(0);
  });

  it("shows the same generic 'check your email' page and never signs in", async () => {
    mockFetch({ status: 202, body: { accepted: true, dev_verification_token: null } });
    render(<AuthForm mode="register" />);
    await fill("a@example.test", PW, /create account/i);
    expect(await screen.findByText(/check your email/i)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/if this address can be used/i);
    expect(screen.getByRole("status")).not.toHaveTextContent(/already|exists/i);   // no enumeration hint
    expect(hardNavigate).not.toHaveBeenCalled();
  });

  it("surfaces a rate-limit error and stays on the form", async () => {
    mockFetch(problem(429, "Too many attempts. Try again in 60 minute(s).", "rate-limited"));
    render(<AuthForm mode="register" />);
    await fill("a@example.test", PW, /create account/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/too many attempts/i);
    expect(screen.queryByText(/check your email/i)).not.toBeInTheDocument();
  });
});

describe("login", () => {
  it("signs in with a full page navigation to the dashboard", async () => {
    mockFetch({ status: 200, body: { user: {} } });
    render(<AuthForm mode="login" />);
    await fill("a@example.test", PW, /sign in/i);
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith("/"));
  });

  it.each([["/watches", "/watches"], ["//evil.example", "/"], ["https://evil.example", "/"]])(
    "only follows same-site next= targets (%s -> %s)", async (next, expected) => {
      nav.params = new URLSearchParams({ next });
      mockFetch({ status: 200, body: { user: {} } });
      render(<AuthForm mode="login" />);
      await fill("a@example.test", PW, /sign in/i);
      await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith(expected));
    });

  it("shows the generic credential error and stays put", async () => {
    mockFetch(problem(401, "Invalid email or password", "credentials-invalid"));
    render(<AuthForm mode="login" />);
    await fill("a@example.test", "wrong-password-12", /sign in/i);
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
    expect(hardNavigate).not.toHaveBeenCalled();
  });

  it("offers a new confirmation link when the email is unconfirmed, and answers generically", async () => {
    const calls = mockFetch(problem(403, "Confirm your email address first.", "email-not-verified"),
      { status: 202, body: { accepted: true, dev_verification_token: null } });
    render(<AuthForm mode="login" />);
    await fill("a@example.test", PW, /sign in/i);
    await userEvent.setup().click(await screen.findByRole("button", { name: /new confirmation link/i }));
    expect(await screen.findByText(/check your email/i)).toBeInTheDocument();
    expect(calls[1]).toMatchObject({ url: "/api/v1/auth/verify-email/resend", body: { email: "a@example.test" } });
  });

  it("links to password reset", () => {
    render(<AuthForm mode="login" />);
    expect(screen.getByRole("link", { name: /forgot password/i })).toHaveAttribute("href", "/forgot-password");
  });
});

describe("email confirmation", () => {
  const link = () => { nav.params = new URLSearchParams({ token: "t".repeat(32) }); };

  it("does nothing on load (scanners cannot use the link up), then submits token + chosen password", async () => {
    link();
    const calls = mockFetch({ status: 204 });
    render(<VerifyEmail />);
    expect(calls).toHaveLength(0);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/password/i), PW);
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByText(/email confirmed/i)).toBeInTheDocument();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ url: "/api/v1/auth/verify-email", body: { token: "t".repeat(32), password: PW } });
  });

  it("validates the password length locally", async () => {
    link();
    const calls = mockFetch();
    render(<VerifyEmail />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/password/i), "short");
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 12/i);
    expect(calls).toHaveLength(0);
  });

  it("reports an invalid, used or expired link", async () => {
    link();
    mockFetch(problem(400, "invalid", "invalid-token"));
    render(<VerifyEmail />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/password/i), PW);
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/invalid or has expired/i);
  });

  it("keeps the form and shows the message on a rate limit (the link may still be valid)", async () => {
    link();
    mockFetch(problem(429, "Too many attempts. Try again in 15 minute(s).", "rate-limited"));
    render(<VerifyEmail />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/password/i), PW);
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/too many attempts/i);
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
  });

  it("reports a missing token without calling the API", () => {
    const calls = mockFetch();
    render(<VerifyEmail />);
    expect(screen.getByRole("alert")).toHaveTextContent(/invalid or has expired/i);
    expect(calls).toHaveLength(0);
  });
});

describe("password reset", () => {
  it("gives the same message for any address", async () => {
    mockFetch({ status: 202, body: { accepted: true, dev_reset_token: null } });
    render(<ForgotPasswordForm />);
    await userEvent.setup().type(screen.getByLabelText(/email/i), "ghost@example.test");
    await userEvent.setup().click(screen.getByRole("button", { name: /send reset link/i }));
    expect(await screen.findByRole("status")).toHaveTextContent(/if an account exists/i);
  });

  it("refuses a link without a token", () => {
    render(<ResetPasswordForm />);
    expect(screen.getByRole("alert")).toHaveTextContent(/incomplete/i);
  });

  it("validates length locally, then submits token + new password", async () => {
    nav.params = new URLSearchParams({ token: "r".repeat(32) });
    const calls = mockFetch({ status: 204 });
    render(<ResetPasswordForm />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/new password/i), "short");
    await u.click(screen.getByRole("button", { name: /change password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 12/i);
    expect(calls).toHaveLength(0);
    await u.clear(screen.getByLabelText(/new password/i));
    await u.type(screen.getByLabelText(/new password/i), "brand-new-passphrase-3");
    await u.click(screen.getByRole("button", { name: /change password/i }));
    expect(await screen.findByRole("status")).toHaveTextContent(/password changed/i);
    expect(calls[0]).toMatchObject({ url: "/api/v1/auth/password-reset/confirm", body: { token: "r".repeat(32), new_password: "brand-new-passphrase-3" } });
  });

  it("explains a used or expired link and offers a new one", async () => {
    nav.params = new URLSearchParams({ token: "r".repeat(32) });
    mockFetch(problem(400, "This reset link is invalid or has expired", "invalid-token"));
    render(<ResetPasswordForm />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/new password/i), "brand-new-passphrase-3");
    await u.click(screen.getByRole("button", { name: /change password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/invalid or has expired/i);
    expect(screen.getByRole("link", { name: /request a new link/i })).toHaveAttribute("href", "/forgot-password");
  });
});

describe("session handling in the app shell", () => {
  it("sends an expired session to login, remembering where the user was", async () => {
    nav.path = "/watches";
    window.history.pushState({}, "", "/watches?x=1");
    mockFetch(problem(401, "Authentication required", "auth-required"));
    render(<AppShell>content</AppShell>);
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith(`/login?next=${encodeURIComponent("/watches?x=1")}`));
    expect(screen.queryByText("content")).not.toBeInTheDocument();   // nothing private rendered
  });

  it("does not redirect on a server outage, and says so", async () => {
    mockFetch({ status: 503 });
    render(<AppShell>content</AppShell>);
    expect(await screen.findByText(/cannot reach the server/i)).toBeInTheDocument();
    expect(hardNavigate).not.toHaveBeenCalled();
  });

  it("signs out through the API and always leaves with a full reload, even if the session already expired", async () => {
    const calls = mockFetch({ status: 200, body: { id: "u", email: "a@example.test", plan: "free", created_at: "" } },
      problem(401, "Authentication required", "auth-required"));
    render(<AppShell>content</AppShell>);
    await userEvent.setup().click((await screen.findAllByRole("button", { name: /sign out/i }))[0]);
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith("/login"));
    expect(calls[1]).toMatchObject({ url: "/api/v1/auth/logout", method: "POST" });
  });
});

describe("breached passwords", () => {
  const msg = "This password has appeared in known data breaches. Please choose a different one.";

  it("registration shows the rejection and stays on the form", async () => {
    mockFetch(problem(422, msg, "password-compromised"));
    render(<AuthForm mode="register" />);
    await fill("a@example.test", "Password-in-a-breach-1", /create account/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/known data breaches/i);
    expect(screen.queryByText(/check your email/i)).not.toBeInTheDocument();
  });

  it("confirmation keeps the form (the link is still valid) so another password can be tried", async () => {
    nav.params = new URLSearchParams({ token: "t".repeat(32) });
    const calls = mockFetch(problem(422, msg, "password-compromised"), { status: 204 });
    render(<VerifyEmail />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/password/i), "Password-in-a-breach-1");
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/known data breaches/i);
    await u.clear(screen.getByLabelText(/password/i));
    await u.type(screen.getByLabelText(/password/i), "unusual-horse-staple-battery-42");
    await u.click(screen.getByRole("button", { name: /confirm email/i }));
    expect(await screen.findByText(/email confirmed/i)).toBeInTheDocument();
    expect(calls).toHaveLength(2);
  });

  it("reset does not claim the link is dead when only the password was rejected", async () => {
    nav.params = new URLSearchParams({ token: "r".repeat(32) });
    mockFetch(problem(422, msg, "password-compromised"));
    render(<ResetPasswordForm />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText(/new password/i), "Password-in-a-breach-1");
    await u.click(screen.getByRole("button", { name: /change password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/known data breaches/i);
    expect(screen.queryByRole("link", { name: /request a new link/i })).not.toBeInTheDocument();
  });
});
