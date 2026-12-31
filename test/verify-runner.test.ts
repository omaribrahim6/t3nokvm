import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import type { TargetExecutor } from "../src/transport/target.js";
import {
  formatReportMarkdown,
  runMacVerificationSuite,
  writeArtifact,
} from "../src/verify/runner.js";
import { requiredVerifyCapabilities } from "../src/verify/scenarios.js";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "t3nokvm-verify-"));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe("requiredVerifyCapabilities", () => {
  it("always requires protected-prompt and adds per-scenario capabilities", () => {
    expect(requiredVerifyCapabilities(["rfb-capture-and-baseline-ui"], true, true)).toEqual([
      "protected-prompt",
    ]);
    expect(requiredVerifyCapabilities(["virtual-display-headless"], false, false)).toEqual([
      "protected-prompt",
      "virtual-display",
    ]);
    expect(
      requiredVerifyCapabilities(
        [
          "pboard-hang-immunity-and-recovery",
          "keychain-status-unlock-and-hardening",
          "lock-screen-capture-and-unlock",
        ],
        true,
        true,
      ),
    ).toEqual(["protected-prompt", "service-recovery", "keychain", "unlock-session"]);
  });

  it("skips destructive capabilities when not destructive or without a login password", () => {
    const ids = ["pboard-hang-immunity-and-recovery", "lock-screen-capture-and-unlock"];
    expect(requiredVerifyCapabilities(ids, false, true)).toEqual(["protected-prompt"]);
    expect(requiredVerifyCapabilities(ids, true, false)).toEqual([
      "protected-prompt",
      "service-recovery",
    ]);
  });
});

describe("formatReportMarkdown", () => {
  it("keeps multiline and pipe-containing evidence inside one table row", () => {
    const md = formatReportMarkdown({
      generatedAt: "2026-12-20T00:00:00.000Z",
      targetId: "mac",
      macosVersion: "15.7",
      architecture: "arm64",
      hostname: "mac",
      results: [
        {
          id: "rfb-capture-and-baseline-ui",
          title: "Baseline",
          status: "fail",
          durationMs: 5,
          evidence: "Error: boom\n    at a | b\r\n    at c",
          artifacts: [],
        },
      ],
    });
    const row = md.split("\n").find((line) => line.startsWith("| Baseline"));
    expect(row).toBe(
      "| Baseline (`rfb-capture-and-baseline-ui`) | **FAIL** | 5ms | Error: boom<br>    at a \\| b<br>    at c |",
    );
  });

  it("escapes backslashes before pipes so a trailing backslash cannot unescape the pipe, and handles a lone CR", () => {
    const md = formatReportMarkdown({
      generatedAt: "2026-12-20T00:00:00.000Z",
      targetId: "mac",
      macosVersion: "15.7",
      architecture: "arm64",
      hostname: "mac",
      results: [
        {
          id: "rfb-capture-and-baseline-ui",
          title: "Baseline",
          status: "fail",
          durationMs: 5,
          evidence: "C:\\tmp\\| x\ry",
          artifacts: [],
        },
      ],
    });
    const row = md.split("\n").find((line) => line.startsWith("| Baseline"));
    expect(row).toBe(
      "| Baseline (`rfb-capture-and-baseline-ui`) | **FAIL** | 5ms | C:\\\\tmp\\\\\\| x<br>y |",
    );
  });
});

describe.skipIf(process.platform === "win32")("verification output permissions", () => {
  it("creates the output directory 0700 and artifacts 0600", async () => {
    const exec = {
      target: TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7" }),
      execShell: async () => ({ stdout: "HOST=mac\nVER=15.7\nARCH=arm64\n", stderr: "", exitCode: 0 }),
      withRfb: async <T>(fn: (client: unknown) => Promise<T>) =>
        fn({
          captureRawFrame: async () => ({ width: 1, height: 1, displays: [], rgba: Buffer.alloc(4), desktopName: "Mac" }),
        }),
    } as unknown as TargetExecutor;
    const outputDir = join(makeTempDir(), "out");
    const { report, jsonPath } = await runMacVerificationSuite(exec, {
      outputDir,
      scenarioIds: ["rfb-capture-and-baseline-ui"],
    });
    expect(report.results[0]?.status).toBe("pass");
    expect(statSync(outputDir).mode & 0o777).toBe(0o700);
    expect(statSync(jsonPath).mode & 0o777).toBe(0o600);
    expect(statSync(join(outputDir, "01-baseline-rfb.png")).mode & 0o777).toBe(0o600);
  });
});

describe("writeArtifact", () => {
  it("refuses to overwrite an existing file", () => {
    const dir = makeTempDir();
    const path = join(dir, "report.json");
    writeFileSync(path, "original");
    expect(() => writeArtifact(path, "new")).toThrow(/EEXIST/);
    expect(readFileSync(path, "utf8")).toBe("original");
  });

  it.skipIf(process.platform === "win32")("refuses to follow a pre-planted symlink", () => {
    const dir = makeTempDir();
    const victim = join(dir, "victim.txt");
    writeFileSync(victim, "keep me");
    const link = join(dir, "06-lock-screen.png");
    symlinkSync(victim, link);
    expect(() => writeArtifact(link, Buffer.from("png"))).toThrow(/EEXIST/);
    expect(readFileSync(victim, "utf8")).toBe("keep me");
  });
});

describe("runMacVerificationSuite SecurityAgent scenario", () => {
  it("shows the probe in the desktop session and cleans it up even when a trial is blocked", async () => {
    const scripts: string[] = [];
    const exec = {
      target: TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7" }),
      execShell: async (script: string) => {
        scripts.push(script);
        if (script.includes('echo "HOST=')) {
          return {
            stdout: "HOST=mac\nVER=15.7\nARCH=arm64\nHELPER_OK=true\nKARABINER_ACTIVE=false\n",
            stderr: "",
            exitCode: 0,
          };
        }
        if (script.includes("inspect-prompts")) {
          return {
            stdout: JSON.stringify({ available: true, hasProtectedPrompt: false, prompts: [] }),
            stderr: "",
            exitCode: 0,
          };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
      withRfb: async <T>(fn: (client: unknown) => Promise<T>) =>
        fn({
          captureRawFrame: async () => ({ width: 1, height: 1, displays: [], rgba: Buffer.alloc(4), desktopName: "Mac" }),
        }),
    } as unknown as TargetExecutor;

    const { report } = await runMacVerificationSuite(exec, {
      outputDir: join(makeTempDir(), "out"),
      scenarioIds: ["security-agent-admin-prompt"],
    });

    const trials = report.results[0]?.backendTrials ?? [];
    expect(trials.filter((t) => t.status === "blocked").map((t) => t.backend)).toEqual([
      "cgevent",
      "rfb",
    ]);
    expect(scripts.filter((s) => s.includes('launchctl bootstrap "gui/$(id -u)"'))).toHaveLength(2);
    expect(scripts.filter((s) => s.includes('launchctl bootout "gui/$(id -u)/'))).toHaveLength(2);
  });

  it("rejects an existing output directory before inspecting the target Mac", async () => {
    const existingDir = makeTempDir();
    const execShell = vi.fn(async () => ({ stdout: "HOST=mac\n", stderr: "", exitCode: 0 }));
    const exec = {
      target: TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7" }),
      execShell,
    } as unknown as TargetExecutor;

    await expect(
      runMacVerificationSuite(exec, {
        outputDir: existingDir,
        scenarioIds: ["pboard-hang-immunity-and-recovery"],
      }),
    ).rejects.toMatchObject({ code: "EEXIST", message: expect.stringMatching(/already exists/) });
    expect(execShell).not.toHaveBeenCalled();
  });

  it.each(["suspend", "capture", "write"] as const)(
    "still attempts brokered unlock when lock screen %s fails",
    async (failure) => {
      const secretDir = makeTempDir();
      const secretPath = join(secretDir, "pw");
      writeFileSync(secretPath, "hunter2\n", { mode: 0o600 });
      const outputDir = join(makeTempDir(), "lock-out");

      const typed: string[] = [];
      let locked = false;
      const exec = {
        target: TargetConfigSchema.parse({
          id: "mac",
          mode: "ssh",
          host: "10.0.0.7",
          preferredBackend: "rfb",
          loginPasswordRef: { source: "file", path: secretPath },
        }),
        execShell: async (script: string) => {
          if (script.includes("CGSession -suspend")) {
            locked = true;
            if (failure === "suspend") throw new Error("ssh timed out after suspend");
            return { stdout: "", stderr: "", exitCode: 0 };
          }
          if (script.includes('echo "HOST=')) {
            return {
              stdout: `HOST=mac\nVER=15.7\nARCH=arm64\nSCREEN_LOCKED=${locked}\nRESTORE_STATE=0\n`,
              stderr: "",
              exitCode: 0,
            };
          }
          if (script.includes("CGSSessionScreenIsLocked")) {
            return { stdout: `SCREEN_LOCKED=${locked}\n`, stderr: "", exitCode: 0 };
          }
          return { stdout: "", stderr: "", exitCode: 0 };
        },
        withRfb: async <T>(fn: (client: unknown) => Promise<T>) =>
          fn({
            captureRawFrame: async () => {
              if (failure === "capture") throw new Error("capture failed");
              writeFileSync(join(outputDir, "06-lock-screen.png"), "occupied");
              return { width: 1, height: 1, displays: [], rgba: Buffer.alloc(4), desktopName: "Mac" };
            },
            waitUntilInputWorks: async () => undefined,
            typeText: async (text: string) => {
              typed.push(text);
              locked = false;
            },
            pressShortcut: async () => undefined,
            confirmInput: async () => undefined,
          }),
      } as unknown as TargetExecutor;

      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
      let done = false;
      const run = runMacVerificationSuite(exec, {
        outputDir,
        includeDestructive: true,
        scenarioIds: ["lock-screen-capture-and-unlock"],
      }).finally(() => {
        done = true;
      });
      while (!done) {
        await vi.advanceTimersByTimeAsync(1000);
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
      const { report } = await run;
      expect(typed).toEqual(["hunter2"]);
      expect(report.results[0]?.status).toBe("fail");
    },
  );

  it("preserves both capture and recovery unlock errors when both fail", async () => {
    const secretDir = makeTempDir();
    const secretPath = join(secretDir, "pw");
    writeFileSync(secretPath, "hunter2\n", { mode: 0o600 });
    const outputDir = join(makeTempDir(), "lock-both-fail");

    let locked = false;
    const exec = {
      target: TargetConfigSchema.parse({
        id: "mac",
        mode: "ssh",
        host: "10.0.0.7",
        preferredBackend: "rfb",
        loginPasswordRef: { source: "file", path: secretPath },
      }),
      execShell: async (script: string) => {
        if (script.includes("CGSession -suspend")) {
          locked = true;
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (script.includes('echo "HOST=')) {
          return {
            stdout: `HOST=mac\nVER=15.7\nARCH=arm64\nSCREEN_LOCKED=${locked}\nRESTORE_STATE=0\n`,
            stderr: "",
            exitCode: 0,
          };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
      withRfb: async <T>(fn: (client: unknown) => Promise<T>) =>
        fn({
          captureRawFrame: async () => {
            throw new Error("capture boom");
          },
          waitUntilInputWorks: async () => {
            throw new Error("unlock boom");
          },
        }),
    } as unknown as TargetExecutor;

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    let done = false;
    const run = runMacVerificationSuite(exec, {
      outputDir,
      includeDestructive: true,
      scenarioIds: ["lock-screen-capture-and-unlock"],
    }).finally(() => {
      done = true;
    });
    while (!done) {
      await vi.advanceTimersByTimeAsync(1000);
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    const { report } = await run;
    expect(report.results[0]?.status).toBe("fail");
    expect(report.results[0]?.evidence).toContain("capture boom");
    expect(report.results[0]?.evidence).toContain("unlock boom");
  });
});
