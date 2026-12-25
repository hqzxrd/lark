import { useEffect, useState } from "react";
import { CircleNotch } from "@phosphor-icons/react";
import { useApp } from "@/app/providers";
import type { Profile } from "@/shared/api/types";
import { larkApi } from "@/shared/api/tauri";
import {
  formatError,
  formatHostPort,
  formatProfileProtocol,
} from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { Modal } from "@/shared/ui/Modal";

interface EditProfileYamlModalProps {
  profile: Profile | null;
  onClose: () => void;
  onSaved: (profile: Profile) => void;
}

export function EditProfileYamlModal({
  profile,
  onClose,
  onSaved,
}: EditProfileYamlModalProps) {
  const { refreshProfiles, refreshStatus } = useApp();
  const [yaml, setYaml] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const profileId = profile?.id ?? null;

  useEffect(() => {
    if (!profileId) {
      setYaml("");
      setError(null);
      setLoadFailed(false);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setYaml("");
    setLoading(true);
    setLoadFailed(false);
    setError(null);
    larkApi
      .profileToYaml(profileId)
      .then((text) => {
        if (!cancelled) setYaml(text);
      })
      .catch((err) => {
        if (!cancelled) {
          setLoadFailed(true);
          setError(formatError(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [profileId]);

  const handleClose = () => {
    if (saving) return;
    onClose();
  };

  const handleSave = async () => {
    if (saving || loading || loadFailed || !profile || !yaml.trim()) return;
    setSaving(true);
    setError(null);
    try {
      const updated = await larkApi.updateProfileYaml(profile.id, yaml);
      onSaved(updated);
      onClose();
    } catch (err) {
      setError(formatError(err));
      void Promise.allSettled([refreshProfiles(), refreshStatus()]);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={profile !== null}
      onClose={handleClose}
      title={profile ? profile.name : "YAML"}
      subtitle={
        profile
          ? `${formatProfileProtocol(profile)} · ${formatHostPort(profile.server, profile.port)}`
          : undefined
      }
      widthClass="max-w-[600px]"
      footer={
        <>
          <Button variant="ghost" disabled={saving} onClick={handleClose}>
            Отмена
          </Button>
          <Button
            variant="primary"
            disabled={loading || loadFailed || !yaml.trim()}
            loading={saving}
            onClick={() => void handleSave()}
          >
            Сохранить YAML
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {loading ? (
          <div className="flex h-[260px] items-center justify-center text-[var(--text-secondary)]">
            <CircleNotch weight="bold" className="h-5 w-5 animate-spin" />
          </div>
        ) : !loadFailed ? (
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-subtle)]">
            <textarea
              value={yaml}
              disabled={saving}
              onChange={(e) => {
                setYaml(e.target.value);
                if (error) setError(null);
              }}
              rows={13}
              spellCheck={false}
              className="w-full resize-none bg-transparent p-3 font-mono text-[12px] leading-relaxed text-[var(--text-primary)] focus:outline-none select-text disabled:opacity-55"
            />
          </div>
        ) : null}

        {error && (
          <div className="rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 px-3 py-2 text-[12px] text-[var(--status-danger)]">
            {error}
          </div>
        )}
      </div>
    </Modal>
  );
}
