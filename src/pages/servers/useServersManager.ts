/**
 * Manages server profiles list, latency probes, deletion locks, and import/YAML edit modals.
 */

import { useCallback, useState } from "react";
import { useConfig, useUi, useVpn } from "@/app/runtime";
import { larkApi } from "@/shared/api/tauri";
import type { Profile } from "@/shared/api/types";
import { formatError, UI_MESSAGES } from "@/shared/i18n";
import { isVpnActiveState } from "@/shared/lib/format";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useBusyKeys } from "@/shared/lib/useBusyKeys";

export function useServersManager() {
  const { notify } = useUi();
  const { status, togglingVpn, switchingProfileId, switchProfile, refreshStatus } = useVpn();
  const { profiles, settings, refreshProfiles } = useConfig();

  const [importOpen, setImportOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const { busy: testingAll, isBusy: isTestingAll, run: runTestAll } = useAsyncAction();
  const { busyKeys: testingIds, acquire: acquireTesting, release: releaseTesting } = useBusyKeys();
  const {
    busyKeys: deletingIds,
    busyKeysRef: deletingIdsRef,
    acquire: acquireDeleting,
    release: releaseDeleting,
  } = useBusyKeys();

  const activeId = status.activeProfileId ?? settings.activeProfileId;

  const refreshAfterMutation = useCallback(() => {
    void Promise.all([refreshProfiles(), refreshStatus()]).catch((err) => {
      notify(formatError(err), "error");
    });
  }, [notify, refreshProfiles, refreshStatus]);

  const handleTestSingle = useCallback(
    async (profileId: string) => {
      if (isTestingAll() || deletingIdsRef.current.has(profileId) || !acquireTesting(profileId)) {
        return;
      }
      try {
        await larkApi.testProfileDelay(profileId);
        await refreshProfiles();
      } catch (err) {
        notify(formatError(err), "error");
      } finally {
        releaseTesting(profileId);
      }
    },
    [acquireTesting, deletingIdsRef, isTestingAll, notify, refreshProfiles, releaseTesting],
  );

  const handleTestAll = useCallback(async () => {
    if (profiles.length === 0) return;
    await runTestAll(async () => {
      try {
        await larkApi.testAllDelays();
        await refreshProfiles();
      } catch (err) {
        notify(formatError(err), "error");
      }
    });
  }, [notify, profiles.length, refreshProfiles, runTestAll]);

  const handleDelete = useCallback(
    async (profile: Profile) => {
      if (isTestingAll() || switchingProfileId === profile.id || !acquireDeleting(profile.id)) {
        return;
      }
      try {
        await larkApi.deleteProfile(profile.id);
        await Promise.all([refreshProfiles(), refreshStatus()]);
        notify(UI_MESSAGES.profileDeleted(profile.name), "info");
      } catch (err) {
        notify(formatError(err), "error");
      } finally {
        releaseDeleting(profile.id);
      }
    },
    [acquireDeleting, isTestingAll, notify, refreshProfiles, refreshStatus, releaseDeleting, switchingProfileId],
  );

  return {
    profiles,
    activeId,
    isConnected: isVpnActiveState(status.state),
    togglingVpn,
    switchingProfileId,
    switchProfile,
    importOpen,
    setImportOpen,
    editingProfile,
    setEditingProfile,
    testingAll,
    testingIds,
    deletingIds,
    refreshAfterMutation,
    handleTestSingle,
    handleTestAll,
    handleDelete,
    notify,
  };
}
