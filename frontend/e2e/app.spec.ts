import { expect, test, type Page } from "@playwright/test";

const USER = process.env.E2E_USERNAME || "admin";
const PASSWORD = process.env.E2E_PASSWORD || "e2e-password";

async function login(page: Page) {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByRole("textbox", { name: "Username" }).fill(USER);
  await page.getByRole("textbox", { name: "Password" }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("login reaches the dashboard", async ({ page }) => {
  await login(page);
  await expect(page.getByText("Total findings")).toBeVisible();
  await expect(page.getByRole("link", { name: "Findings" }).first()).toBeVisible();
});

test("seeded finding is listed and opens", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Findings" }).first().click();
  const row = page.getByRole("link", { name: "E2E weak TLS" });
  await expect(row).toBeVisible();
  await row.click();
  await expect(
    page.getByRole("heading", { name: "E2E weak TLS" }),
  ).toBeVisible();
  await expect(page.getByText("E2E impact")).toBeVisible();
});

test("scope allows in-scope and refuses out-of-scope", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Scope" }).first().click();
  const input = page.getByPlaceholder("https://host/path, host or CIDR");

  await input.fill("https://a.lab.test/");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText(/^allowed/)).toBeVisible();

  await input.fill("https://evil.example/");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText(/^refused/)).toBeVisible();
});

test("automation page exposes the agent tools", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Automation" }).click();
  for (const tab of ["Planner", "API discovery", "JWT analysis", "Exposure probe"]) {
    await expect(page.getByRole("tab", { name: tab })).toBeVisible();
  }
});

test("admin sees user and audit views", async ({ page }) => {
  await login(page);
  await expect(page.getByRole("link", { name: "Users" })).toBeVisible();
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
});

test("findings page is paginated", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Findings" }).first().click();
  await expect(page.getByText(/1–\d+ of \d+/)).toBeVisible();
});

test("saved views can be created", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Findings" }).first().click();
  const name = `E2E view ${Date.now()}`;
  await page.getByPlaceholder("Save current filters as…").fill(name);
  await page.getByRole("button", { name: "Save view" }).click();
  await expect(page.locator(`option:has-text("${name}")`)).toHaveCount(1);
});

test("theme toggle persists", async ({ page }) => {
  await login(page);
  await page.getByRole("button", { name: "Toggle colour theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});
