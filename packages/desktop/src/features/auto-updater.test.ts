import { EventEmitter } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { UUID } from "builder-util-runtime";
import { describe, expect, it, vi } from "vitest";

const { autoUpdaterMock, getAllWindowsMock, desktopSettingsMock } = vi.hoisted(() => {
  const handlers = new Map<string, Set<(value: unknown) => void>>();
  return {
    getAllWindowsMock: vi.fn<() => unknown[]>(() => []),
    desktopSettingsMock: {
      mode: "automatic" as "automatic" | "notify" | "off",
      error: null as Error | null,
    },
    autoUpdaterMock: {
      handlers: {
        get: (event: string) => (value: unknown) => {
          for (const listener of handlers.get(event) ?? []) {
            listener(value);
          }
        },
      },
      logger: {
        debug: vi.fn(),
        error: vi.fn((message: unknown) => console.error(message)),
        info: vi.fn(),
        warn: vi.fn(),
      },
      checkForUpdates: vi.fn(),
      downloadUpdate: vi.fn(),
      on: vi.fn((event: string, handler: (value: unknown) => void) => {
        let set = handlers.get(event);
        if (!set) {
          set = new Set();
          handlers.set(event, set);
        }
        set.add(handler);
      }),
      removeListener: vi.fn((event: string, handler: (value: unknown) => void) => {
        handlers.get(event)?.delete(handler);
      }),
      quitAndInstall: vi.fn(),
    },
  };
});

vi.mock("electron", () => ({
  app: {
    // No userData path: update pacing has no state file here, so it paces nothing.
    getPath: vi.fn(),
    isPackaged: true,
  },
  autoUpdater: undefined,
  BrowserWindow: {
    getAllWindows: getAllWindowsMock,
  },
}));

vi.mock("../settings/desktop-settings-electron.js", () => ({
  getDesktopSettingsStore: () => ({
    get: async () => {
      if (desktopSettingsMock.error) {
        throw desktopSettingsMock.error;
      }
      return {
        releaseChannel: "stable",
        updates: { mode: desktopSettingsMock.mode },
        notifications: { playSound: true },
        daemon: { manageBuiltInDaemon: true, keepRunningAfterQuit: true },
      };
    },
  }),
}));

vi.mock("electron-updater", () => ({
  autoUpdater: autoUpdaterMock,
}));

import {
  checkForAppUpdate,
  createAppUpdateLifecycleLogger,
  downloadAndInstallUpdate,
  installAppUpdateOnQuit,
  resolveStagingUserId,
  runElectronQuitAndInstall,
  shouldInstallAppUpdateOnQuit,
  shouldUseWindowProgressBar,
} from "./auto-updater";

describe("checkForAppUpdate", () => {
  // This fork installs updates by manual replacement, so a packaged app never checks, downloads or
  // installs one. The upstream tests for those paths assume a working updater.
  const release = { currentVersion: "1.2.3", releaseChannel: "stable" } as const;

  it.each(["manual", "automatic"] as const)("skips %s checks in the packaged fork", async (intent) => {
    await expect(checkForAppUpdate({ ...release, intent })).resolves.toMatchObject({
      hasUpdate: false,
      readyToInstall: false,
      currentVersion: "1.2.3",
      latestVersion: "1.2.3",
    });
    expect(autoUpdaterMock.on).not.toHaveBeenCalled();
    expect(autoUpdaterMock.checkForUpdates).not.toHaveBeenCalled();
  });

  it("skips manual installation and installation on quit in the packaged fork", async () => {
    const beforeQuit = vi.fn();
    await expect(downloadAndInstallUpdate(release, beforeQuit)).resolves.toMatchObject({
      installed: false,
      version: release.currentVersion,
    });
    await expect(
      installAppUpdateOnQuit({ ...release, signal: new AbortController().signal }),
    ).resolves.toBe(false);
    expect(beforeQuit).not.toHaveBeenCalled();
    expect(autoUpdaterMock.on).not.toHaveBeenCalled();
    expect(autoUpdaterMock.checkForUpdates).not.toHaveBeenCalled();
    expect(autoUpdaterMock.downloadUpdate).not.toHaveBeenCalled();
    expect(autoUpdaterMock.quitAndInstall).not.toHaveBeenCalled();
  });

  it("skips window progress bars on darwin", () => {
    expect(shouldUseWindowProgressBar("darwin")).toBe(false);
    expect(shouldUseWindowProgressBar("win32")).toBe(true);
    expect(shouldUseWindowProgressBar("linux")).toBe(true);
  });

  it("waits on macOS explicit installs until Squirrel reports an error or signals quit, while returning immediately on quit-time handoff", async () => {
    const updater = Object.assign(new EventEmitter(), {
      quitAndInstall: vi.fn(),
    });
    const nativeUpdater = new EventEmitter();

    const failedInstall = runElectronQuitAndInstall({
      platform: "darwin",
      updater,
      nativeUpdater,
      isSilent: false,
      isForceRunAfter: true,
    });
    expect(
      await Promise.race([failedInstall.then(() => "settled"), Promise.resolve("pending")]),
    ).toBe("pending");

    nativeUpdater.emit("error", new Error("Code signature invalid"));
    await expect(failedInstall).resolves.toEqual({
      started: false,
      errorMessage: "Code signature invalid",
    });
    expect(updater.listenerCount("error")).toBe(0);
    expect(nativeUpdater.listenerCount("error")).toBe(0);
    expect(nativeUpdater.listenerCount("before-quit-for-update")).toBe(0);

    const restartInstall = runElectronQuitAndInstall({
      platform: "darwin",
      updater,
      nativeUpdater,
      isSilent: false,
      isForceRunAfter: true,
    });
    nativeUpdater.emit("before-quit-for-update");
    await expect(restartInstall).resolves.toEqual({ started: true });

    // Quit-time install (isForceRunAfter: false) returns immediately so
    // quit-lifecycle owns its separate handoff deadline.
    await expect(
      runElectronQuitAndInstall({
        platform: "darwin",
        updater,
        nativeUpdater,
        isSilent: true,
        isForceRunAfter: false,
      }),
    ).resolves.toEqual({ started: true });
    expect(nativeUpdater.listenerCount("before-quit-for-update")).toBe(0);

    // Explicit install times out cleanly instead of hanging forever if Squirrel never emits.
    await expect(
      runElectronQuitAndInstall({
        platform: "darwin",
        updater,
        nativeUpdater,
        isSilent: false,
        isForceRunAfter: true,
        timeoutMs: 10,
      }),
    ).resolves.toEqual({
      started: false,
      errorMessage: "Timed out waiting for the update installer to start.",
    });
    expect(updater.listenerCount("error")).toBe(0);
    expect(nativeUpdater.listenerCount("error")).toBe(0);
    expect(nativeUpdater.listenerCount("before-quit-for-update")).toBe(0);
  });

  it("logs the update handoff with current and selected target versions", () => {
    const info = vi.fn();
    const lifecycleLog = createAppUpdateLifecycleLogger({ info });

    lifecycleLog.checkStarted({
      currentVersion: "1.2.3",
      releaseChannel: "stable",
      intent: "manual",
    });
    lifecycleLog.checkCompleted({
      currentVersion: "1.2.3",
      targetVersion: "1.2.5",
      releaseChannel: "stable",
      intent: "manual",
      hasUpdate: true,
      readyToInstall: true,
      errorMessage: null,
    });
    lifecycleLog.updateDownloaded("1.2.4");
    lifecycleLog.downloadRequested("1.2.5");
    lifecycleLog.quitAndInstallRequested({
      targetVersion: "1.2.5",
      isSilent: false,
      isForceRunAfter: true,
    });

    expect(info).toHaveBeenCalledWith("[auto-updater] check started", {
      currentVersion: "1.2.3",
      releaseChannel: "stable",
      intent: "manual",
    });
    expect(info).toHaveBeenCalledWith("[auto-updater] update downloaded", {
      targetVersion: "1.2.4",
    });
    expect(info).toHaveBeenCalledWith("[auto-updater] download requested", {
      targetVersion: "1.2.5",
    });
    expect(info).toHaveBeenCalledWith("[auto-updater] quitAndInstall requested", {
      targetVersion: "1.2.5",
      isSilent: false,
      isForceRunAfter: true,
    });
  });
});

describe("shouldInstallAppUpdateOnQuit", () => {
  it("keeps Linux AppImage updates on the manual install path", () => {
    expect(shouldInstallAppUpdateOnQuit({ platform: "linux", isAppImage: true })).toBe(false);
    expect(shouldInstallAppUpdateOnQuit({ platform: "linux", isAppImage: false })).toBe(true);
    expect(shouldInstallAppUpdateOnQuit({ platform: "darwin", isAppImage: false })).toBe(true);
    expect(shouldInstallAppUpdateOnQuit({ platform: "win32", isAppImage: false })).toBe(true);
  });
});

describe("resolveStagingUserId", () => {
  it("creates and then reuses the on-disk staging user id", async () => {
    const tempDir = await mkdtemp(path.join(os.tmpdir(), "paseo-updater-id-"));
    const filePath = path.join(tempDir, ".updaterId");

    try {
      const first = await resolveStagingUserId(filePath);
      const stored = (await readFile(filePath, "utf8")).trim();
      const second = await resolveStagingUserId(filePath);

      expect(UUID.check(stored)).toBeTruthy();
      expect(second).toBe(first);
    } finally {
      await rm(tempDir, { force: true, recursive: true });
    }
  });
});
