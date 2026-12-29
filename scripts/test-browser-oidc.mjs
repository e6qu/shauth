// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { chromium } from "playwright";
import { isStrictOIDCIdentity } from "./oidc-claims.mjs";
import { requiredShauthPublicURL } from "./test-public-url.mjs";

const issuer = requiredShauthPublicURL();
const hydraAdmin = "http://localhost:4445";
const callbackURL = "http://localhost:5555/callback";
const clientID = "shauth-integration-client";
const clientSecret = process.env.SHAUTH_OIDC_CLIENT_SECRET;
const password = process.env.SHAUTH_BOOTSTRAP_ADMIN_PASSWORD;

assert.ok(clientSecret, "SHAUTH_OIDC_CLIENT_SECRET is required");
assert.ok(password, "SHAUTH_BOOTSTRAP_ADMIN_PASSWORD is required");

const state = crypto.randomBytes(32).toString("hex");
let resolveCallback;
let rejectCallback;
const callback = new Promise((resolve, reject) => {
  resolveCallback = resolve;
  rejectCallback = reject;
});

const server = http.createServer(async (request, response) => {
  try {
    const callbackRequest = new URL(request.url, callbackURL);
    assert.equal(callbackRequest.pathname, "/callback");
    assert.equal(callbackRequest.searchParams.get("state"), state);
    const code = callbackRequest.searchParams.get("code");
    assert.ok(code, "OIDC callback omitted the authorization code");

    const tokenResponse = await fetch(`${issuer}/oauth2/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: callbackURL,
        client_id: clientID,
        client_secret: clientSecret,
      }),
    });
    assert.equal(tokenResponse.status, 200, `token exchange returned HTTP ${tokenResponse.status}`);
    const tokens = await tokenResponse.json();
    assert.ok(tokens.access_token, "token exchange omitted the access token");
    assert.ok(tokens.id_token, "token exchange omitted the ID token");
    const idTokenPayload = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url"));
    assert.ok(idTokenPayload.sid, "ID token omitted the correlated provider session ID");
    assert.equal(idTokenPayload.email_verified, true, "ID token did not preserve verified-email evidence");
    assert.equal(isStrictOIDCIdentity(idTokenPayload), true, "ID token did not satisfy the strict relying-party identity contract");

    const introspectionResponse = await fetch(`${hydraAdmin}/admin/oauth2/introspect`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokens.access_token }),
    });
    assert.equal(introspectionResponse.status, 200, `access-token introspection returned HTTP ${introspectionResponse.status}`);
    const introspection = await introspectionResponse.json();
    assert.equal(introspection.active, true, "issued access token was not active");
    assert.equal(introspection.ext?.email_verified, true, "access token did not preserve verified-email evidence");
    assert.equal(isStrictOIDCIdentity(introspection.ext), true, "access token did not satisfy the strict relying-party identity contract");

    const userInfoResponse = await fetch(`${issuer}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    assert.equal(userInfoResponse.status, 200, `UserInfo returned HTTP ${userInfoResponse.status}`);
    const user = await userInfoResponse.json();
    assert.equal(user.preferred_username, "admin");
    assert.equal(user.email, "admin@localhost.test");
    assert.equal(user.email_verified, true, "UserInfo did not preserve verified-email evidence");
    assert.equal(user.role, "admin");
    assert.equal(isStrictOIDCIdentity(user), true, "UserInfo did not satisfy the strict relying-party identity contract");

    response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    response.end("OIDC browser flow completed");
    resolveCallback();
  } catch (error) {
    response.writeHead(500, { "content-type": "text/plain; charset=utf-8" });
    response.end("OIDC browser flow failed");
    rejectCallback(error);
  }
});

await new Promise((resolve, reject) => {
  server.once("error", reject);
  server.listen(5555, "127.0.0.1", resolve);
});

const browser = await chromium.launch({ headless: true });
try {
  const guest = await browser.newPage({locale: "ru-RU", viewport: {width: 390, height: 844}});
  await guest.goto(issuer + "/login?next=/access");
  assert.equal(await guest.locator("html").getAttribute("lang"), "ru");
  await guest.getByRole("link", {name: "Запросить доступ через GitHub"}).waitFor();
  assert.ok(await guest.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  for (const [choice, lang] of [["en","en"],["ru","ru"],["auto","ru"]]) {
    await guest.locator("select[name=language]").selectOption(choice);
    await Promise.all([guest.waitForNavigation(), guest.locator(".locale button").click()]);
    assert.equal(new URL(guest.url()).searchParams.get("next"), "/access");
    assert.equal(await guest.locator("html").getAttribute("lang"), lang);
  }
  await guest.close();
  const page = await browser.newPage();
  const browserErrors = [];
  const browserAssets = [];
  const htmxRequests = [];
  page.on("request", (request) => {
    if (["script", "stylesheet", "image", "font", "media"].includes(request.resourceType())) {
      browserAssets.push(request.url());
    }
    if (request.method() === "POST" && request.url() === `${issuer}/admin/users`) {
      htmxRequests.push(request.headers()["hx-request"]);
    }
  });
  page.on("console", (message) => {
    if (message.type() === "error") browserErrors.push(message.text());
  });
  page.on("pageerror", (error) => browserErrors.push(error.message));
  page.on("requestfailed", (request) => browserErrors.push(`${request.url()}: ${request.failure()?.errorText ?? "request failed"}`));

  const authorizationURL = new URL("/oauth2/auth", issuer);
  authorizationURL.search = new URLSearchParams({
    client_id: clientID,
    response_type: "code",
    scope: "openid profile email offline_access",
    redirect_uri: callbackURL,
    state,
  });
  await page.goto(authorizationURL.toString());
  await page.locator("#username").fill("admin");
  await page.locator("#password").fill(password);
  await page.getByRole("button", { name: "Sign in with password" }).click();
  await Promise.race([
    callback,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`OIDC browser callback timed out: ${browserErrors.join("; ")}`)), 30_000)),
  ]);
  await page.getByText("OIDC browser flow completed").waitFor();

  const username = `htmx-${crypto.randomBytes(6).toString("hex")}`;
  await page.goto(`${issuer}/admin/users`);
  await page.locator("#new-username").fill(username);
  await page.locator("#new-email").fill(`${username}@localhost.test`);
  const requesterPassword = crypto.randomBytes(24).toString("base64url");
  await page.locator("#new-password").fill(requesterPassword);
  await page.getByRole("button", { name: "Create local user" }).click();
  await page.locator("#users").getByRole("link", { name: username }).waitFor();
  await page.locator("#user-create-feedback").getByRole("status").filter({ hasText: `Created the account ${username}.` }).waitFor();
  assert.equal(await page.locator("#new-username").inputValue(), "", "an accepted account left its values in the form");
  // A rejected account is explained in the form's live region and keeps the
  // operator's input, instead of failing silently.
  await page.locator("#new-username").fill(username);
  await page.locator("#new-email").fill(`${username}-again@localhost.test`);
  await page.locator("#new-password").fill(crypto.randomBytes(24).toString("base64url"));
  await page.getByRole("button", { name: "Create local user" }).click();
  await page.locator("#user-create-feedback").getByRole("alert").waitFor();
  assert.equal(await page.locator("#new-username").inputValue(), username, "a rejected account lost the operator's input");
  assert.equal(await page.locator("#users").getByRole("link", { name: username }).count(), 1);
  assert.equal(page.url(), `${issuer}/admin/users`);
  assert.deepEqual(htmxRequests, ["true", "true"]);
  assert.deepEqual([...new Set(browserAssets)].sort(), [
    `${issuer}/assets/htmx-2.0.8.min.js`,
    `${issuer}/assets/theme.js`,
  ]);
  assert.deepEqual(browserErrors, []);

  const requester = await browser.newPage();
  await requester.goto(issuer + "/login?next=/access");
  await requester.locator("#username").fill(username);
  await requester.locator("#password").fill(requesterPassword);
  await requester.getByRole("button", { name: "Sign in with password" }).click();
  await requester.waitForURL(issuer + "/access");
  const request = requester.getByRole("button", {name: /^Request access to /}).first();
  const application = await request.locator("..").locator("..").getByRole("heading").innerText();
  await request.click();
  await requester.getByRole("status").filter({hasText:"Request sent"}).waitFor();
  assert.equal((await requester.request.get(issuer + "/api/v1/admin/access")).status(), 403);
  await page.goto(issuer + "/admin/access");
  const item = page.getByRole("article").filter({hasText:username}).filter({hasText:application});
  await item.getByRole("button",{name:"Approve"}).click();
  await item.getByRole("button",{name:"Revoke access"}).waitFor();
  const access = await (await requester.request.get(issuer + "/api/v1/access")).json();
  assert.equal(access.requests[0].status, "approved");
  assert.equal(access.requests[0].app, application);
  await requester.close();
} finally {
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}
