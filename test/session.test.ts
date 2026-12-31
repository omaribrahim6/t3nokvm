import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { SCREEN_LOCKED_TEST, SCREEN_LOCK_STATE, SECURE_INPUT_PID_COMMAND } from "../src/macos/session.js";

/** Runs a command as user 502 on a Mac whose kernel lists these sessions, as `ioreg` prints them. */
function run(sessions: string[], command: string) {
  const list = sessions.map((s) => `{"kCGSessionLoginDoneKey"=Yes,${s},"kCGSSessionIDKey"=257}`).join(",");
  return spawnSync("/bin/sh", ["-c", `ioreg() { printf '%s\\n' "$LIST"; }; id() { echo 502; }; ${command}`], {
    encoding: "utf8",
    env: {
      ...process.env,
      LIST: `+-o Root  <class IORegistryEntry>\n      "IOConsoleLocked" = No\n      "IOConsoleUsers" = (${list})\n      "IOKitDiagnostics" = {"Classes"={"A"=0}}`,
    },
  });
}

const me = '"kCGSSessionUserIDKey"=502';
const other = '"kCGSSessionOnConsoleKey"=Yes,"kCGSSessionUserIDKey"=501';
const locked = '"CGSSessionScreenIsLocked"=Yes';
const typing = (pid: number) => `"kCGSSessionSecureInputPID"=${pid}`;

describe.skipIf(process.platform === "win32")("reading the login session", () => {
  it.each([
    ["this user's screen is locked", [`${locked},${me}`], true],
    ["this user's screen is unlocked", [me], false],
    ["only another user's screen is locked", [me, `${locked},${other}`], false],
    ["only this user's screen is locked", [other, `${me},${locked}`], true],
    ["nobody is logged in", [], false],
  ])("knows the lock state when %s", (_name, sessions, isLocked) => {
    expect(run(sessions, SCREEN_LOCKED_TEST).status === 0).toBe(isLocked);
  });

  it.each([
    ["this user's screen is locked", [`${locked},${me}`], "true"],
    ["this user's screen is unlocked", [me], "false"],
    ["nobody is logged in", [], "unknown"],
  ])("prints tri-state lock status when %s", (_name, sessions, expected) => {
    expect(run(sessions, SCREEN_LOCK_STATE).stdout.trim()).toBe(expected);
  });

  it("prints unknown when login has not finished yet", () => {
    const res = spawnSync(
      "/bin/sh",
      ["-c", `ioreg() { printf '%s\\n' "$LIST"; }; id() { echo 502; }; ${SCREEN_LOCK_STATE}`],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          LIST: `+-o Root  <class IORegistryEntry>\n      "IOConsoleUsers" = ({"kCGSessionLoginDoneKey"=No,"kCGSSessionOnConsoleKey"=Yes,${me}})`,
        },
      },
    );
    expect(res.stdout.trim()).toBe("unknown");
  });

  it.each([
    ["this user's", [`${me},${typing(11)}`, `${other},${typing(22)}`], "11"],
    ["nobody's when only another user has one focused", [me, `${other},${typing(22)}`], ""],
    ["the login window's before this user logs in", [`"kCGSSessionOnConsoleKey"=Yes,${typing(33)}`], "33"],
  ])("finds the focused password field: %s", (_name, sessions, pid) => {
    expect(run(sessions, SECURE_INPUT_PID_COMMAND).stdout.trim()).toBe(pid);
  });
});
