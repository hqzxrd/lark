import { Gauge, HardDrives, Plus } from "@phosphor-icons/react";
import { ProfileCard } from "@/entities/profile/ProfileCard";
import { EditProfileYamlModal } from "@/features/import-profile/EditProfileYamlModal";
import { ImportProfileModal } from "@/features/import-profile/ImportProfileModal";
import { UI_MESSAGES } from "@/shared/i18n";
import { Button } from "@/shared/ui/Button";
import { EmptyState } from "@/shared/ui/EmptyState";
import { useServersManager } from "./servers/useServersManager";

export function ServersPage() {
  const manager = useServersManager();

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">Серверы</h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {manager.profiles.length}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            variant="secondary"
            size="sm"
            disabled={manager.profiles.length === 0}
            loading={manager.testingAll}
            onClick={() => void manager.handleTestAll()}
          >
            <Gauge weight="duotone" className="h-3.5 w-3.5" />
            Тест пинга
          </Button>
          <Button variant="primary" size="sm" onClick={() => manager.setImportOpen(true)}>
            <Plus weight="bold" className="h-3.5 w-3.5" />
            Импорт
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-0.5 pb-2">
        {manager.profiles.length === 0 ? (
          <EmptyState
            icon={<HardDrives weight="duotone" className="h-5 w-5" />}
            title="Нет серверов"
            action={
              <Button variant="primary" size="sm" onClick={() => manager.setImportOpen(true)}>
                <Plus weight="bold" className="h-3.5 w-3.5" />
                Импортировать профиль
              </Button>
            }
          />
        ) : (
          manager.profiles.map((profile) => {
            const isDeleting = manager.deletingIds.has(profile.id);
            const canSelect = manager.switchingProfileId === null && !manager.togglingVpn && !isDeleting;
            return (
              <ProfileCard
                key={profile.id}
                profile={profile}
                active={profile.id === manager.activeId}
                connected={manager.isConnected}
                testing={manager.testingAll || manager.testingIds.has(profile.id)}
                switching={manager.switchingProfileId === profile.id}
                deleting={isDeleting}
                selectDisabled={!canSelect}
                onSelect={(id) => {
                  if (canSelect && id !== manager.activeId) {
                    void manager.switchProfile(id);
                  }
                }}
                onTestDelay={(id) => void manager.handleTestSingle(id)}
                onEditYaml={(p) => manager.setEditingProfile(p)}
                onDelete={(p) => void manager.handleDelete(p)}
              />
            );
          })
        )}
      </div>

      <ImportProfileModal
        open={manager.importOpen}
        onClose={() => manager.setImportOpen(false)}
        onImported={(count) => {
          manager.refreshAfterMutation();
          manager.notify(UI_MESSAGES.profilesImported(count), "ok");
        }}
      />

      <EditProfileYamlModal
        profile={manager.editingProfile}
        onClose={() => manager.setEditingProfile(null)}
        onSaved={() => {
          manager.refreshAfterMutation();
          manager.notify(UI_MESSAGES.profileYamlSaved, "ok");
        }}
        onSaveError={manager.refreshAfterMutation}
      />
    </div>
  );
}
