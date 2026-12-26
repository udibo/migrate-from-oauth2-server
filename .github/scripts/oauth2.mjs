import { isDeepStrictEqual } from "node:util";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const dependency = "@udibo/oauth2";
const required = ["Test on Node 22", "Test on Node 24"];

function onlyPin(before, after) {
  const old = before.dependencies?.[dependency];
  const next = after.dependencies?.[dependency];
  if (![old, next].every(v => typeof v === "string" && /^\d+\.\d+\.\d+$/.test(v))) return false;
  if (old.localeCompare(next, "en", { numeric: true }) >= 0) return false;
  const expected = structuredClone(before);
  expected.dependencies[dependency] = next;
  return isDeepStrictEqual(expected, after);
}

export function validLock(before, after, manifest, release) {
  const path = "node_modules/" + dependency;
  const entry = after.packages[path];
  if (manifest.dependencies[dependency] !== release.version ||
      entry.version !== release.version || entry.resolved !== release.dist.tarball ||
      entry.integrity !== release.dist.integrity) return false;
  const expected = structuredClone(before);
  expected.packages[""].dependencies[dependency] = release.version;
  expected.packages[path] = entry;
  return isDeepStrictEqual(expected, after);
}

export function eligible(repo, run, pr, files, before, after, checks, status) {
  return pr.state === "open" && !pr.draft && pr.user.login === "dependabot[bot]" &&
    pr.head.repo?.full_name === repo && pr.base.ref === "main" &&
    pr.head.ref === run.head_branch && pr.head.sha === run.head_sha &&
    pr.changed_files === 2 && files.length === 2 &&
    ["package.json", "package-lock.json"].every(name =>
      files.some(f => f.filename === name && f.status === "modified")) &&
    onlyPin(before, after) &&
    checks.total_count === checks.check_runs.length &&
    required.every(name => checks.check_runs.some(c => c.name === name && c.app.slug === "github-actions")) &&
    checks.check_runs.every(c => c.status === "completed" && c.conclusion === "success") &&
    (status.total_count === 0 || status.state === "success");
}

function api(path, ...options) {
  return JSON.parse(execFileSync("gh", ["api", path, ...options], { encoding: "utf8" }));
}

async function main() {
  const { workflow_run: run, repository } = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH));
  const repo = repository.full_name;
  const root = "repos/" + repo;
  const head = encodeURIComponent(repository.owner.login + ":" + run.head_branch);
  const prs = api(root + "/pulls?state=open&base=main&head=" + head);
  if (prs.length !== 1) return;
  const path = root + "/pulls/" + prs[0].number;
  const pr = api(path);
  const commit = root + "/commits/" + run.head_sha;
  const file = (sha, name) => JSON.parse(Buffer.from(
    api(root + "/contents/" + name + "?ref=" + sha).content, "base64"));
  const meta = api(commit);
  if (meta.author?.login !== "dependabot[bot]" || !meta.commit.verification.verified) return;
  const manifest = sha => file(sha, "package.json");
  const lock = sha => file(sha, "package-lock.json");
  const release = await fetch("https://registry.npmjs.org/@udibo%2Foauth2/latest").then(r => r.json());
  if (!validLock(lock(pr.base.sha), lock(run.head_sha), manifest(run.head_sha), release) ||
      !eligible(repo, run, pr, api(path + "/files"), manifest(pr.base.sha), manifest(run.head_sha),
    api(commit + "/check-runs?per_page=100"), api(commit + "/status"))) {
    console.log("Leaving the PR open. The dependency, head or checks did not match.");
    return;
  }
  if (!api(root).allow_auto_merge || !api(root + "/branches/main").protected) {
    console.log("Waiting for auto-merge and branch protection to be enabled.");
    return;
  }
  const result = api(path + "/merge", "-X", "PUT", "-f", "merge_method=squash", "-f", "sha=" + run.head_sha);
  if (!result.merged) throw new Error(result.message);
  console.log("Merged dependency update at " + result.sha);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await main();
