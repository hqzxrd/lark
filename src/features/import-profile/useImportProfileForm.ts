/**
 * Form state and file/clipboard/drop handlers for importing VPN profiles into Lark.
 */

import { type DragEvent, useEffect, useRef, useState } from "react";
import { IMPORT_FILE_SIZE_ERROR, larkApi, MAX_IMPORT_FILE_BYTES, pickImportFileContent } from "@/shared/api/tauri";
import { formatError } from "@/shared/i18n";

interface UseImportProfileFormInput {
  open: boolean;
  onClose: () => void;
  onImported: (count: number) => void;
}

export function useImportProfileForm({ open, onClose, onImported }: UseImportProfileFormInput) {
  const [input, setInput] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openRef = useRef(open);

  useEffect(() => {
    openRef.current = open;
  }, [open]);

  const clearAndClose = () => {
    setInput("");
    setFileName(null);
    setError(null);
    setDragging(false);
    onClose();
  };

  const resetAndClose = () => {
    if (submitting) return;
    clearAndClose();
  };

  const handleLoadFile = async () => {
    if (submitting) return;
    try {
      const picked = await pickImportFileContent();
      if (!picked || !openRef.current) return;
      setInput(picked.content);
      setFileName(picked.name);
      setError(null);
    } catch (err) {
      if (openRef.current) setError(formatError(err));
    }
  };

  const handlePasteClipboard = async () => {
    if (submitting) return;
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setInput(text);
        setFileName(null);
        setError(null);
      }
    } catch {
      // Clipboard read may be unavailable in restricted contexts.
    }
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (submitting) return;
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setError(IMPORT_FILE_SIZE_ERROR);
      return;
    }
    try {
      const text = await file.text();
      setInput(text);
      setFileName(file.name);
      setError(null);
    } catch (err) {
      setError(formatError(err));
    }
  };

  const handleSubmit = async () => {
    if (submitting || !input.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const imported = await larkApi.importProfiles(input);
      if (imported.length === 0) {
        setError("Не найдено ни одного профиля");
        return;
      }
      clearAndClose();
      onImported(imported.length);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return {
    input,
    setInput,
    fileName,
    dragging,
    setDragging,
    submitting,
    error,
    setError,
    resetAndClose,
    handleLoadFile,
    handlePasteClipboard,
    handleDrop,
    handleSubmit,
  };
}
