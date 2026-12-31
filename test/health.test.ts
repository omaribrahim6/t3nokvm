import { describe, expect, it } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import { inspectMacHealth, isScreenLocked } from "../src/macos/health.js";
import type { ExecResult } from "../src/transport/ssh.js";
import type { TargetExecutor } from "../src/transport/target.js";

function fakeExec(result: ExecResult, rfbPort = 5900): { exec: TargetExecutor; scripts: string[] } {
  const scripts: string[] = [];
  const target = TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7", rfbPort });
  const exec = {
    target,
    execShell: async (script: string) => {
      scripts.push(script);
      return result;
    },
  } as unknown as TargetExecutor;
  return { exec, scripts };
}

describe("inspectMacHealth", () => {
  it("reports an SSH failure instead of fake Screen Sharing and pboard issues", async () => {
    const { exec } = fakeExec({
      stdout: "",
      stderr: "ssh: connect to host 10.0.0.7 port 22: Connection refused",
      exitCode: 255,
    });
    await expect(inspectMacHealth(exec)).rejects.toThrow(
      /Could not reach 10\.0\.0\.7 over SSH \(exit 255\).*Connection refused.*Remote Login/,
    );
  });

  it("says how to fix SSH sign-in problems", async () => {
    const failure = (stderr: string) =>
      inspectMacHealth(fakeExec({ stdout: "", stderr, exitCode: 255 }).exec).catch((e: Error) => e.message);
    expect(await failure("omar@10.0.0.7: Permission denied (publickey).")).toContain("`ssh-copy-id ");
    expect(await failure("Host key verification failed.")).toMatch(/Run `ssh .*10\.0\.0\.7` once/);
  });

  it("probes the configured RFB port passively with netstat before falling back to nc", async () => {
    const { exec, scripts } = fakeExec(
      { stdout: "HOST=mac\nRFB_LISTEN=false\nPBOARD_OK=true\n", stderr: "", exitCode: 0 },
      5901,
    );
    const report = await inspectMacHealth(exec);
    expect(scripts[0]).toContain("netstat -an -p tcp");
    expect(scripts[0]).toContain("[.:]5901$");
    expect(scripts[0]).toContain("nc -z 127.0.0.1 5901");
    expect(scripts[0]).not.toContain("lsof");
    expect(scripts[0]).not.toContain("5900");
    expect(report.issues.join("\n")).toContain("TCP 5901");
  });

  it("treats unknown screen lock state as null instead of unlocked", async () => {
    const { exec } = fakeExec({
      stdout: "HOST=mac\nRFB_LISTEN=true\nPBOARD_OK=true\nSCREEN_LOCKED=unknown\n",
      stderr: "",
      exitCode: 0,
    });
    const report = await inspectMacHealth(exec);
    expect(report.screenLocked).toBeNull();
    expect(await isScreenLocked(fakeExec({ stdout: "unknown\n", stderr: "", exitCode: 0 }).exec)).toBeNull();
    expect(await isScreenLocked(fakeExec({ stdout: "true\n", stderr: "", exitCode: 0 }).exec)).toBe(true);
    expect(await isScreenLocked(fakeExec({ stdout: "false\n", stderr: "", exitCode: 0 }).exec)).toBe(false);
  });
});
