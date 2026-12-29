import type { Page } from "@playwright/test";

import { PASSWORD, confirmIn, expect, mailedCode, mailedReset, sheet, signUpFresh, test } from "./fixtures";

const QUESTION = "Did you set this up?";

async function comeInByCode(page: Page, email: string) {
  await page.goto("/login/code");
  await page.getByLabel(/email/i).first().fill(email);
  await page.getByRole("button", { name: /send|email|code/i }).first().click();
  await page.locator("input[name=code]").fill(await mailedCode(email));
  await page.locator("input[name=code]").press("Enter");
}

async function signInWith(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel(/email/i).fill(email);
  await page.getByLabel(/password/i).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

async function addKey(page: Page): Promise<string> {
  const name = `key ${crypto.randomUUID().slice(0, 8)}`;
  await confirmIn(page, "/account/api-keys");
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: /create/i }).click();
  await expect(sheet(page)).toContainText(name);
  return name;
}

test("who set the account up enters its password and keeps everything", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  const other = await (await browser.newContext()).newPage();
  await comeInByCode(other, email);
  await expect(other.getByRole("heading", { name: QUESTION })).toBeVisible();
  await expect(sheet(other)).toContainText("A password");
  await expect(sheet(other)).toContainText("1 place it is signed in");

  // Asking changed nothing.
  await page.goto("/account/profile");
  await expect(sheet(page)).toContainText(`${email} — not verified yet`);

  await other.getByLabel("The account's password").fill("not the password");
  await other.getByRole("button", { name: "Sign in and keep everything" }).click();
  await expect(other.getByRole("alert")).toContainText("That isn't this account's password.");
  await other.getByLabel("The account's password").fill(PASSWORD);
  await other.getByRole("button", { name: "Sign in and keep everything" }).click();
  await expect(other).not.toHaveURL(/\/login/);
  for (const signedIn of [other, page]) {
    await signedIn.goto("/account/profile");
    await expect(sheet(signedIn)).toContainText(`${email} — verified`);
  }
  await other.context().close();
});

test("a forgotten password is reset from the question", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  const holder = await (await browser.newContext()).newPage();
  await comeInByCode(holder, email);
  await expect(sheet(holder)).toContainText("Not sure? Leave this page: nothing changes.");
  await expect(sheet(holder)).toContainText("Organizations stay, with everyone in them.");
  await holder.getByRole("link", { name: "Forgot the password? Reset it" }).click();
  await expect(holder).toHaveURL(/\/forgot-password/);
  // Nothing was answered.
  await page.goto("/account/profile");
  await expect(sheet(page)).toContainText(`${email} — not verified yet`);
  await holder.context().close();
});

test("the question open in two tabs is answered once", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  const context = await browser.newContext();
  const holder = await context.newPage();
  await comeInByCode(holder, email);
  // The same page, as a second tab has it.
  const ticket = await holder.locator('form[action="/login/remove"] input[name=ticket]').inputValue();
  await holder.getByLabel("The account's password").fill(PASSWORD);
  await holder.getByRole("button", { name: "Sign in and keep everything" }).click();
  await expect(holder).not.toHaveURL(/\/login/);

  const late = await context.newPage();
  await late.goto("/login");
  await late.evaluate((value) => {
    const form = document.createElement("form");
    form.method = "post";
    form.action = "/login/remove";
    const field = document.createElement("input");
    field.name = "ticket";
    field.value = value;
    form.append(field);
    document.body.append(form);
    form.submit();
  }, ticket);
  await expect(late.getByRole("heading", { name: "This question is closed" })).toBeVisible();
  await page.goto("/account/profile");
  await expect(sheet(page)).toContainText(`${email} — verified`);
  await context.close();
});

test("what somebody else set up is removed when asked to", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  const holder = await (await browser.newContext()).newPage();
  await comeInByCode(holder, email);
  await holder.getByRole("button", { name: "Remove them and sign in" }).click();
  await holder.goto("/account/profile");
  await expect(sheet(holder)).toContainText(`${email} — verified`);

  await page.goto("/account/profile");
  await expect(page).toHaveURL(/\/login/);
  await signInWith(page, email, PASSWORD);
  await expect(page.getByRole("alert")).toBeVisible();
  // It was confirmed: nobody is asked a second time.
  await page.waitForTimeout(1500);
  await comeInByCode(page, email);
  await page.goto("/account/profile");
  await expect(sheet(page)).toContainText(`${email} — verified`);
  await holder.context().close();
});

test("a reset says what else is there and leaves it when told to", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  const key = await addKey(page);
  const holder = await (await browser.newContext()).newPage();
  await holder.goto("/forgot-password");
  await holder.getByLabel(/email/i).fill(email);
  await holder.getByRole("button", { name: "Send reset link" }).click();
  await expect(sheet(holder)).toContainText("on its way");
  await holder.goto(await mailedReset(email));
  await expect(sheet(holder)).toContainText("1 API key");
  await holder.getByLabel("Password").fill("another-long-battery-91");
  await holder.getByLabel("I set these up. Leave them.").check();
  await holder.getByRole("button", { name: "Set password" }).click();
  await expect(holder.getByRole("button", { name: "Set password" })).toHaveCount(0);
  await signInWith(holder, email, "another-long-battery-91");
  await expect(holder).not.toHaveURL(/\/login/);
  await holder.goto("/account/api-keys");
  await expect(sheet(holder)).toContainText(key);
  await holder.context().close();
});
