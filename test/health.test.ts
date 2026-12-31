import { spawnSync } from "node:child_process";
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

  it.skipIf(process.platform === "win32")(
    "matches macOS netstat tcp4/tcp6/tcp46 LISTEN rows for the exact port only",
    async () => {
      const { exec, scripts } = fakeExec(
        { stdout: "HOST=mac\nRFB_LISTEN=true\nPBOARD_OK=true\n", stderr: "", exitCode: 0 },
        5900,
      );
      await inspectMacHealth(exec);
      const rfbProbe = scripts[0]!.match(
        /if command -v netstat[\s\S]*?nc -z 127\.0\.0\.1 5900[\s\S]*?echo "RFB_LISTEN=false"; fi/,
      )?.[0];
      expect(rfbProbe).toBeTruthy();

      const runProbe = (netstatOutput: string) =>
        spawnSync("/bin/sh", ["-c", `netstat() { printf '%s\\n' "$NETSTAT_OUT"; }; ${rfbProbe}`], {
          encoding: "utf8",
          env: { ...process.env, NETSTAT_OUT: netstatOutput },
        }).stdout.trim();

      expect(runProbe("tcp4       0      0  *.5900                 *.*                    LISTEN")).toBe("RFB_LISTEN=true");
      expect(runProbe("tcp6       0      0  ::1.5900               *.*                    LISTEN")).toBe("RFB_LISTEN=true");
      expect(runProbe("tcp46      0      0  *.5900                 *.*                    LISTEN")).toBe("RFB_LISTEN=true");
      expect(runProbe("tcp4       0      0  127.0.0.1:5900         *.*                    LISTEN")).toBe("RFB_LISTEN=true");
      expect(runProbe("tcp4       0      0  *.15900                *.*                    LISTEN")).toBe("RFB_LISTEN=false");
      expect(runProbe("tcp4       0      0  127.0.0.1.5900         127.0.0.1.54321        ESTABLISHED")).toBe("RFB_LISTEN=false");
    },
  );

  it("treats unknown screen lock state as null and tolerates noisy login shell output", async () => {
    const { exec } = fakeExec({
      stdout: "HOST=mac\nRFB_LISTEN=true\nPBOARD_OK=true\nSCREEN_LOCKED=unknown\n",
      stderr: "",
      exitCode: 0,
    });
    const report = await inspectMacHealth(exec);
    expect(report.screenLocked).toBeNull();
    expect(await isScreenLocked(fakeExec({ stdout: "SCREEN_LOCKED=unknown\n", stderr: "", exitCode: 0 }).exec)).toBeNull();
    expect(await isScreenLocked(fakeExec({ stdout: "welcome from profile\nSCREEN_LOCKED=true\n", stderr: "", exitCode: 0 }).exec)).toBe(true);
    expect(await isScreenLocked(fakeExec({ stdout: "welcome from profile\nSCREEN_LOCKED=false\n", stderr: "", exitCode: 0 }).exec)).toBe(false);
    expect(await isScreenLocked(fakeExec({ stdout: "welcomeSCREEN_LOCKED=false\n", stderr: "", exitCode: 0 }).exec)).toBe(false);
  });
});
