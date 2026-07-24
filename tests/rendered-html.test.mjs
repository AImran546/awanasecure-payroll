import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

async function render() {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);

  return worker.fetch(
    new Request("http://localhost/", {
      headers: { accept: "text/html" },
    }),
    {
      ASSETS: {
        fetch: async () => new Response("Not found", { status: 404 }),
      },
    },
    {
      waitUntil() {},
      passThroughOnException() {},
    },
  );
}

test("server-renders the AwanaSecure login experience", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);

  const html = await response.text();
  assert.match(html, /<title>AwanaSecure Payroll<\/title>/i);
  assert.match(html, /Payroll that stays private while it is being calculated/);
  assert.match(html, /Enter secure workspace/);
  assert.match(html, /HR Maker/);
  assert.match(html, /Bank Admin/);
  assert.match(html, /Synthetic demonstration data only/);
  assert.doesNotMatch(html, /codex-preview|Your site is taking shape/i);
});

test("contains the complete FYP workflow and no starter dependencies", async () => {
  const [page, layout, packageJson] = await Promise.all([
    readFile(new URL("../app/page.tsx", import.meta.url), "utf8"),
    readFile(new URL("../app/layout.tsx", import.meta.url), "utf8"),
    readFile(new URL("../package.json", import.meta.url), "utf8"),
  ]);

  for (const requirement of [
    "Employee records",
    "Operational inputs",
    "Payroll workspace",
    "Approval centre",
    "Bank Portal",
    "Audit",
    "Security centre",
    "Void-and-replace",
    "CKKS",
  ]) {
    assert.match(page, new RegExp(requirement, "i"));
  }

  assert.match(layout, /AwanaSecure Payroll/);
  assert.doesNotMatch(packageJson, /react-loading-skeleton/);
  assert.doesNotMatch(page, /_sites-preview|SkeletonPreview/);
});
