import { execFileSync } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import { getLogicalDisplaySize } from "../src/macos/backends.js";
import { pullMacClipboard, pushMacClipboard } from "../src/macos/clipboard.js";
import { inspectMacHealth, recoverMacServices } from "../src/macos/health.js";
import {
  classifyListedWindows,
  detectProtectedPrompts,
  inspectActivePrompts,
  type ListedWindow,
} from "../src/macos/prompts.js";
import type { ExecResult } from "../src/transport/ssh.js";
import { TargetExecutor, withDeadline } from "../src/transport/target.js";

/** A Mac without the t3nokvm-macos helper, answering `osascript` with `windows`. */
function stockMac(result: Partial<ExecResult> = {}, windows: unknown[] = []) {
  const exec = new TargetExecutor(
    TargetConfigSchema.parse({ id: `stock-${Math.random()}`, mode: "ssh", host: "127.0.0.1" }),
  );
  const scripts: string[] = [];
  vi.spyOn(exec, "execShell").mockImplementation(async (script) => {
    scripts.push(script);
    const stdout = script.includes("CGWindowListCopyWindowInfo") ? JSON.stringify(windows) : "";
    return { stdout, stderr: "", exitCode: 0, ...result };
  });
  return { exec, scripts };
}

const EXTENSIONS = "/System/Library/ExtensionKit/Extensions";
let nextNumber = 1;
const windowOf = (ownerName: string, ownerPath: string, onScreen = true, width = 499): ListedWindow => ({
  number: nextNumber++,
  onScreen,
  ownerName,
  ownerPath,
  windowTitle: "",
  pid: 42,
  layer: 0,
  bounds: { x: 951, y: 38, width, height: 835 },
});
const settings = (onScreen = true) =>
  windowOf("System Settings", "/System/Applications/System Settings.app/Contents/MacOS/System Settings", onScreen, 715);
const privacyPage = () =>
  windowOf("Privacy & Security", `${EXTENSIONS}/SecurityPrivacyExtension.appex/Contents/MacOS/SecurityPrivacyExtension`, false);
const soundPage = () => windowOf("Sound", `${EXTENSIONS}/Sound.appex/Contents/MacOS/Sound`, false);
const app = (name: string) => windowOf(name, `/Applications/${name}.app/Contents/MacOS/${name}`);

describe("Macs without the helper or Xcode Command Line Tools", () => {
  it("allows ordinary input when no protected window is open", async () => {
    const { exec } = stockMac({}, [app("TextEdit"), settings(), soundPage()]);
    expect(await detectProtectedPrompts(exec)).toMatchObject({ protectedActive: false, available: true });
  });

  it("detects password prompts, but not ones that are off screen", async () => {
    const agent = "/System/Library/Frameworks/Security.framework/SecurityAgent";
    const { exec } = stockMac({}, [windowOf("SecurityAgent", agent)]);
    const { prompts, source } = await inspectActivePrompts(exec);
    expect(source).toBe("window-list");
    expect(prompts.map((p) => p.kind)).toEqual(["security-agent"]);
    const hidden = stockMac({}, [windowOf("SecurityAgent", agent, false)]);
    expect(await detectProtectedPrompts(hidden.exec)).toMatchObject({ protectedActive: false });
  });

  it("protects System Settings only while the Privacy & Security page is showing", async () => {
    const kinds = async (windows: ListedWindow[]) =>
      (await inspectActivePrompts(stockMac({}, windows).exec)).prompts.map((p) => p.kind);
    const showing = ["system-settings-privacy"];
    expect(await kinds([settings(), privacyPage()])).toEqual(showing);
    // The window of the page that was left behind can linger.
    expect(await kinds([settings(), privacyPage(), soundPage()])).toEqual([]);
    expect(await kinds([settings(), privacyPage(), soundPage(), privacyPage()])).toEqual(showing);
    expect(await kinds([settings(false), privacyPage()])).toEqual([]);
    // Newer windows of ordinary apps do not lift the protection.
    expect(await kinds([settings(), privacyPage(), app("TextEdit")])).toEqual(showing);
  });

  it("passes --no-buttons to the native helper when includeButtons is false", async () => {
    const { exec, scripts } = stockMac();
    await inspectActivePrompts(exec, { includeButtons: false });
    expect(scripts[0]).toContain("inspect-prompts --no-buttons");
  });

  it("detects hosted LocalAuthenticationRemoteService sheets inside the topmost dialog", () => {
    const dialog: ListedWindow = {
      number: 10,
      onScreen: true,
      ownerName: "System Settings",
      ownerPath: "/System/Applications/System Settings.app/Contents/MacOS/System Settings",
      windowTitle: "Use Password",
      pid: 100,
      layer: 0,
      alpha: 1,
      bounds: { x: 400, y: 200, width: 420, height: 260 },
    };
    const remoteAuth: ListedWindow = {
      number: 11,
      onScreen: false,
      ownerName: "LocalAuthenticationRemoteServic",
      ownerPath: "/System/Library/Frameworks/LocalAuthentication.framework/Support/LocalAuthenticationRemoteService.xpc",
      windowTitle: "",
      pid: 101,
      layer: 0,
      alpha: 1,
      bounds: { x: 420, y: 240, width: 380, height: 180 },
    };
    const staleBackground: ListedWindow = {
      ...remoteAuth,
      number: 12,
      bounds: { x: 0, y: 0, width: 500, height: 500 },
    };

    const floating: ListedWindow = {
      number: 13,
      onScreen: true,
      ownerName: "PIPAgent",
      ownerPath: "/System/Library/CoreServices/PIPAgent.app/Contents/MacOS/PIPAgent",
      windowTitle: "",
      pid: 102,
      layer: 3,
      alpha: 1,
      bounds: { x: 20, y: 20, width: 200, height: 120 },
    };
    const largeWindow: ListedWindow = {
      number: 14,
      onScreen: true,
      ownerName: "Safari",
      ownerPath: "/Applications/Safari.app/Contents/MacOS/Safari",
      windowTitle: "Docs",
      pid: 103,
      layer: 0,
      alpha: 1,
      bounds: { x: 0, y: 0, width: 1200, height: 900 },
    };

    expect(classifyListedWindows([dialog, remoteAuth]).map((p) => [p.kind, p.ownerName])).toEqual([
      ["security-agent", "LocalAuthenticationRemoteService"],
    ]);
    expect(classifyListedWindows([floating, largeWindow, dialog, remoteAuth]).map((p) => [p.kind, p.ownerName])).toEqual([
      ["security-agent", "LocalAuthenticationRemoteService"],
    ]);
    expect(classifyListedWindows([dialog, staleBackground])).toEqual([]);
    expect(classifyListedWindows([{ ...dialog, onScreen: false }, remoteAuth])).toEqual([]);
  });

  it("never runs the python3 or swift stubs, which open an install dialog on the Mac", async () => {
    const { exec, scripts } = stockMac();
    await inspectActivePrompts(exec);
    await getLogicalDisplaySize(exec);
    await inspectMacHealth(exec);
    await recoverMacServices(exec);
    await pullMacClipboard(exec);
    await pushMacClipboard(exec, "x");
    expect(scripts.length).toBeGreaterThanOrEqual(6);
    for (const script of scripts) expect(script).not.toMatch(/python|swift/);
  });

  it("moves clipboard text as UTF-8 and explains a hung pasteboard", async () => {
    const { exec, scripts } = stockMac();
    await pushMacClipboard(exec, "مرحبا 👍");
    await pullMacClipboard(exec);
    for (const script of scripts) expect(script).toContain("LC_CTYPE=UTF-8");
    await expect(pullMacClipboard(stockMac({ exitCode: 124 }).exec)).rejects.toThrow(/may be hung/);
  });
});

describe("recovering the clipboard service", () => {
  it.each([
    ["leaves a responsive one alone", "PBOARD_ALREADY_OK", { recovered: 0, warnings: 0 }],
    ["reports a restart", "PBOARD_VERIFIED_OK", { recovered: 1, warnings: 0 }],
    ["warns when a restart did not help", "PBOARD_STILL_DEGRADED", { recovered: 0, warnings: 1 }],
  ])("%s", async (_name, stdout, expected) => {
    const { exec, scripts } = stockMac({ stdout });
    const result = await recoverMacServices(exec);
    expect(result.recovered).toHaveLength(expected.recovered);
    expect(result.warnings).toHaveLength(expected.warnings);
    expect(scripts[0]).toMatch(/^if .*pbpaste.*then echo PBOARD_ALREADY_OK; else killall -9 pboard/s);
  });
});

describe.skipIf(process.platform === "win32")("withDeadline", () => {
  const run = (seconds: number, command: string, input = "") => {
    try {
      const stdout = execFileSync("/bin/sh", ["-c", withDeadline(seconds, command)], { input, encoding: "utf8" });
      return { stdout, status: 0 };
    } catch (err) {
      return { stdout: "", status: (err as { status: number }).status };
    }
  };

  it("passes stdin, stdout and the exit code through", () => {
    expect(run(5, "cat; echo ' done'", "it's")).toEqual({ stdout: "it's done\n", status: 0 });
    expect(run(5, "exit 3").status).toBe(3);
  });

  it("kills the whole pipeline at the deadline", () => {
    const start = Date.now();
    expect(run(1, "sleep 20 | cat").status).toBe(124);
    expect(Date.now() - start).toBeLessThan(5000);
  });
});
