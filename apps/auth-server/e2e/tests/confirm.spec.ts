import type { Page } from "@playwright/test";

import { PASSWORD, expect, mailedCode, sheet, signUpFresh, test } from "./fixtures";

async function changeAddress(page: Page, to: string) {
  await page.getByLabel("New address").fill(to);
  await page.getByRole("button", { name: /change address/i }).click();
}

test("an account with a password changes its address by way of the confirm page", async ({ page }) => {
  const email = await signUpFresh(page);
  await page.goto("/account/profile");
  await changeAddress(page, `moved-${email}`);

  await expect(page).toHaveURL(/\/account\/confirm\?return_to=/);
  await expect(page.getByRole("heading", { name: "Confirm it's you" })).toBeVisible();
  await page.getByLabel("Your password").fill("not the password");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/account\/confirm/);
  await page.getByLabel("Your password").fill(PASSWORD);
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page).toHaveURL(/\/account\/profile/);
  await changeAddress(page, `moved-${email}`);
  await expect(page.getByRole("status")).toContainText(/confirm it below/i);
  await page.reload();
  await expect(sheet(page)).toContainText(`moved-${email} — not verified yet`);

  await page.getByRole("button", { name: "Send a code" }).click();
  await expect(page.getByRole("status")).toContainText(/on its way/i);
  await page.getByLabel("Code", { exact: true }).fill(await mailedCode(`moved-${email}`));
  await page.getByRole("button", { name: "Confirm address" }).click();
  await expect(page.getByRole("status")).toContainText(/address is confirmed/i);
  await expect(sheet(page)).toContainText(`moved-${email} — verified`);
});

test("an account without a password does it with a mailed code", async ({ page }) => {
  const email = `code-${crypto.randomUUID().slice(0, 8)}@local.test`;
  await page.goto("/login/code");
  await page.getByLabel(/email/i).first().fill(email);
  await page.getByRole("button", { name: /send|email|code/i }).first().click();
  await page.locator("input[name=code], input[name=otp]").first().fill(await mailedCode(email));
  await page.locator("input[name=code], input[name=otp]").first().press("Enter");
  await page.goto("/account/profile");
  await expect(sheet(page)).toContainText(email);

  await changeAddress(page, `moved-${email}`);
  await expect(page).toHaveURL(/\/account\/confirm\?return_to=/);
  await expect(page.getByLabel("Your password")).toHaveCount(0);
  await page.waitForTimeout(1500);
  await page.getByRole("button", { name: "Send a code" }).click();
  await expect(page.getByRole("status")).toContainText(/on its way/i);
  await page.getByLabel("Code", { exact: true }).fill(await mailedCode(email));
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(/\/account\/profile/);
  await changeAddress(page, `moved-${email}`);
  await expect(page.getByRole("status")).toContainText(/confirm it below/i);
  await page.reload();
  await expect(sheet(page)).toContainText(`moved-${email}`);
});

test("a passkey is added from its page after confirming", async ({ page }) => {
  await signUpFresh(page);
  const client = await page.context().newCDPSession(page);
  await client.send("WebAuthn.enable");
  await client.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
  await page.goto("/account/passkeys");
  await expect(page.getByRole("button", { name: /add a passkey/i })).toHaveCount(0);
  await page.getByRole("link", { name: "Confirm it's you first" }).click();
  await page.getByLabel("Your password").fill(PASSWORD);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(/\/account\/passkeys/);
  await page.getByLabel("Name").fill("Virtual key");
  await page.getByRole("button", { name: /add a passkey/i }).click();
  await expect(page.getByRole("cell", { name: "Virtual key" })).toBeVisible();
});
