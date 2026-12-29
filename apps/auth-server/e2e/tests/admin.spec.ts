import { createHmac } from "node:crypto";

import { confirmIn, expect, mailedCode, PASSWORD, PEOPLE, signIn, signUpFresh, test } from "./fixtures";

/** What an authenticator app shows now for `key`. */
function codeNow(key: string): string {
  const letters = [...key].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c));
  const bits = letters.map((n) => n.toString(2).padStart(5, "0")).join("");
  const secret = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
  const at = Buffer.alloc(8);
  at.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac("sha1", secret).update(at).digest();
  const number = mac.readUInt32BE(mac[19] & 15) & 0x7fffffff;
  return String(number % 1_000_000).padStart(6, "0");
}

test("an administrator becomes somebody and comes back", async ({ page }) => {
  await signIn(page, PEOPLE.ada);
  await page.goto("/admin/users");
  const row = page.getByRole("row").filter({ hasText: PEOPLE.alan });
  await row.locator('form[action="/admin/users/impersonate"] button').click();
  await expect(page).toHaveURL(/\/account\/profile/);

  // Every page says so, and the way back is on it.
  const back = page.getByRole("button", { name: "Stop impersonating" });
  for (const path of ["/account", "/orgs", "/auth/device", "/admin/users"]) {
    await page.goto(path);
    await expect(page.getByText("You are signed in as someone else.")).toBeVisible();
    await expect(back).toBeInViewport();
  }
  await expect(page.getByText(PEOPLE.grace)).toBeHidden();
  await page.goto("/account/profile");
  await back.click();
  await expect(page).toHaveURL(/\/admin\/users/);
  await expect(row).toBeVisible();
  await page.goto("/account/profile");
  await expect(back).toBeHidden();
});

test("an administrator turns off a second factor somebody has lost", async ({ page, browser }) => {
  const email = await signUpFresh(page);
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "Send a code" }).click();
  await page.getByLabel("Code", { exact: true }).fill(await mailedCode(email));
  await page.getByRole("button", { name: "Confirm address" }).click();
  await confirmIn(page, "/account/two-factor");
  await page.getByRole("button", { name: "Set up two-factor" }).click();
  const key = await page.getByLabel("Setup key").inputValue();
  await page.getByLabel("Code from your app").fill(codeNow(key));
  await page.getByRole("button", { name: "Turn on two-factor" }).click();
  await expect(page.getByRole("button", { name: "Turn off two-factor" })).toBeVisible();

  const office = await (await browser.newContext()).newPage();
  await signIn(office, PEOPLE.ada);
  await office.goto("/admin/users");
  const row = office.getByRole("row").filter({ hasText: email });
  await expect(async () => {
    if (!(await row.isVisible())) await office.getByRole("link", { name: "Next" }).click();
    await expect(row).toBeVisible({ timeout: 1000 });
  }).toPass();
  await expect(row).toContainText("They are told by mail");
  await row.getByRole("button", { name: "Turn 2FA off" }).click();
  await expect(office.getByRole("status")).toHaveText("Second factor turned off.");
  await office.context().close();

  // The password alone, and no question for a code.
  await page.context().clearCookies();
  await signIn(page, email);
  await expect(page).not.toHaveURL(/two-factor/);
});

// The same server by its number is another site than by its name.
for (const [name, form, fields] of [
  ["an admin's form", "/admin/users/ban", { user_id: "00000000-0000-0000-0000-000000000000" }],
  ["a device's approval", "/auth/device/approve", { user_code: "WDJBMJHT" }],
  ["a sign-in", "/login", { email: PEOPLE.ada, password: PASSWORD }],
] as const) {
  test(`${name} sent from another site does nothing`, async ({ page, baseURL }) => {
    await signIn(page, PEOPLE.ada);
    await page.goto(`${baseURL!.replace("localhost", "127.0.0.1")}/login`);
    await page.evaluate(
      ([action, fields]) => {
        const form = document.createElement("form");
        form.method = "post";
        form.action = action;
        for (const [name, value] of Object.entries(fields)) {
          form.append(Object.assign(document.createElement("input"), { name, value }));
        }
        form.append(Object.assign(document.createElement("button"), { textContent: "Go" }));
        document.body.replaceChildren(form);
      },
      [`${baseURL}${form}`, fields] as const,
    );
    await page.getByRole("button", { name: "Go" }).click();
    await expect(page.getByRole("heading", { name: "Nothing was done" })).toBeVisible();
  });
}
