import { useRef, useState } from "react";
import { Gauge, HardDrives, Plus } from "@phosphor-icons/react";
import { useApp } from "@/app/providers";
import { ProfileCard } from "@/entities/profile/ProfileCard";
import { EditProfileYamlModal } from "@/features/import-profile/EditProfileYamlModal";
import { ImportProfileModal } from "@/features/import-profile/ImportProfileModal";
import { larkApi } from "@/shared/api/tauri";
import type { Profile } from "@/shared/api/types";
import { formatError } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { EmptyState } from "@/shared/ui/EmptyState";

export function ServersPage() {
  const {
    profiles,
    status,
    settings,
    togglingVpn,
    switchingProfileId,
    switchProfile,
    refreshProfiles,
    refreshStatus,
    notify,
  } = useApp();

  const [importOpen, setImportOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [testingAll, setTestingAll] = useState(false);
  const [testingIds, setTestingIds] = useState<Set<string>>(() => new Set());
  const [deletingIds, setDeletingIds] = useState<Set<string>>(() => new Set());
  const testingAllRef = useRef(false);
  const testingIdsRef = useRef<Set<string>>(new Set());
  const deletingIdsRef = useRef<Set<string>>(new Set());

  const activeId = status.activeProfileId ?? settings.activeProfileId;

  const handleTestSingle = async (profileId: string) => {
    if (
      testingAllRef.current ||
      testingIdsRef.current.has(profileId) ||
      deletingIdsRef.current.has(profileId)
    ) {
      return;
    }
    testingIdsRef.current.add(profileId);
    setTestingIds((prev) => new Set(prev).add(profileId));
    try {
      await larkApi.testProfileDelay(profileId);
      await refreshProfiles();
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      testingIdsRef.current.delete(profileId);
      setTestingIds((prev) => {
        const next = new Set(prev);
        next.delete(profileId);
        return next;
      });
    }
  };

  const handleTestAll = async () => {
    if (testingAllRef.current || profiles.length === 0) return;
    testingAllRef.current = true;
    setTestingAll(true);
    try {
      await larkApi.testAllDelays();
      await refreshProfiles();
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      testingAllRef.current = false;
      setTestingAll(false);
    }
  };

  const handleDelete = async (profile: Profile) => {
    if (
      testingAllRef.current ||
      deletingIdsRef.current.has(profile.id) ||
      switchingProfileId === profile.id
    ) {
      return;
    }
    deletingIdsRef.current.add(profile.id);
    setDeletingIds((prev) => new Set(prev).add(profile.id));
    try {
      await larkApi.deleteProfile(profile.id);
      await Promise.all([refreshProfiles(), refreshStatus()]);
      notify(`Удалён: ${profile.name}`, "info");
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      deletingIdsRef.current.delete(profile.id);
      setDeletingIds((prev) => {
        const next = new Set(prev);
        next.delete(profile.id);
        return next;
      });
    }
  };

  const refreshAfterMutation = () => {
    void Promise.all([refreshProfiles(), refreshStatus()]).catch((err) => {
      notify(formatError(err), "error");
    });
  };

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
            Серверы
          </h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {profiles.length}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            variant="secondary"
            size="sm"
            disabled={profiles.length === 0}
            loading={testingAll}
            onClick={() => void handleTestAll()}
          >
            <Gauge weight="duotone" className="h-3.5 w-3.5" />
            Тест пинга
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => setImportOpen(true)}
          >
            <Plus weight="bold" className="h-3.5 w-3.5" />
            Импорт
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-0.5 pb-2">
        {profiles.length === 0 ? (
          <EmptyState
            icon={<HardDrives weight="duotone" className="h-5 w-5" />}
            title="Нет серверов"
            action={
              <Button
                variant="primary"
                size="sm"
                onClick={() => setImportOpen(true)}
              >
                <Plus weight="bold" className="h-3.5 w-3.5" />
                Импортировать профиль
              </Button>
            }
          />
        ) : (
          profiles.map((profile) => {
            const isDeleting = deletingIds.has(profile.id);
            const canSelect =
              switchingProfileId === null && !togglingVpn && !isDeleting;
            return (
              <ProfileCard
                key={profile.id}
                profile={profile}
                active={profile.id === activeId}
                connected={status.state === "connected" || status.state === "degraded"}
                testing={testingAll || testingIds.has(profile.id)}
                switching={switchingProfileId === profile.id}
                deleting={isDeleting}
                selectDisabled={!canSelect}
                onSelect={(id) => {
                  if (canSelect && id !== activeId) void switchProfile(id);
                }}
                onTestDelay={(id) => void handleTestSingle(id)}
                onEditYaml={(p) => setEditingProfile(p)}
                onDelete={(p) => void handleDelete(p)}
              />
            );
          })
        )}
      </div>

      <ImportProfileModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={(count) => {
          refreshAfterMutation();
          notify(`Импортировано профилей: ${count}`, "ok");
        }}
      />

      <EditProfileYamlModal
        profile={editingProfile}
        onClose={() => setEditingProfile(null)}
        onSaved={() => {
          refreshAfterMutation();
          notify("YAML сохранён", "ok");
        }}
      />
    </div>
  );
}
