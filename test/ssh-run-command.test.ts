import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import { buildSshBaseArgs, runCommand } from "../src/transport/ssh.js";
import { TargetExecutor } from "../src/transport/target.js";

const dirs: string[] = [];
const originalPath = process.env["PATH"];
afterEach(() => {
  if (originalPath === undefined) delete process.env["PATH"];
  else process.env["PATH"] = originalPath;
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("buildSshBaseArgs", () => {
  it("disables SSH ControlMaster multiplexing so tunnels and probes cannot be hijacked", () => {
    const target = TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7", sshUser: "omar" });
    const args = buildSshBaseArgs(target);
    expect(args).toContain("ControlMaster=no");
    expect(args).toContain("ControlPath=none");
  });
});

describe.skipIf(process.platform === "win32")("TargetExecutor.execBinary", () => {
  it("quotes spaces and single quotes over SSH and preserves stdin", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-ssh-bin-"));
    dirs.push(dir);
    const fakeBin = join(dir, "my helper");
    writeFileSync(
      fakeBin,
      `#!/bin/sh
for arg in "$@"; do printf 'ARG=%s\\n' "$arg"; done
printf 'STDIN=%s\\n' "$(cat)"
`,
    );
    chmodSync(fakeBin, 0o755);

    const fakeSsh = join(dir, "ssh");
    writeFileSync(
      fakeSsh,
      `#!/bin/sh
last=""
for arg in "$@"; do last="$arg"; done
exec /bin/sh -c "$last"
`,
    );
    chmodSync(fakeSsh, 0o755);
    process.env["PATH"] = `${dir}${delimiter}${originalPath ?? ""}`;

    const exec = new TargetExecutor(
      TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7", sshUser: "omar" }),
    );
    const res = await exec.execBinary(fakeBin, ["-n", "with spaces", "o'reilly"], {
      stdin: "s3cr'et\n",
      timeoutMs: 5000,
    });
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe("ARG=-n\nARG=with spaces\nARG=o'reilly\nSTDIN=s3cr'et\n");
  });
});

describe("runCommand output handling", () => {
  it("decodes a multibyte character split across stdout chunks", async () => {
    const script =
      "process.stdout.write(Buffer.from([0xe2, 0x82]));" +
      "setTimeout(() => process.stdout.write(Buffer.from([0xac, 0x0a])), 50);";
    const res = await runCommand(process.execPath, ["-e", script], { timeoutMs: 10_000 });
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe("\u20ac\n");
  });

  it("rejects and kills the child when output exceeds the byte cap", async () => {
    const script = "process.stdout.write('x'.repeat(4096)); setInterval(() => {}, 1000);";
    await expect(
      runCommand(process.execPath, ["-e", script], { timeoutMs: 10_000, maxOutputBytes: 1024 }),
    ).rejects.toThrow(/output exceeded 1024 bytes/);
  });
});
