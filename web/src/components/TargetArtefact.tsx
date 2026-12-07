import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";

import { api, type Target } from "../api";

const button = "rounded border border-white/20 px-3 py-1 text-sm disabled:opacity-40";

function size(bytes: number | null | undefined): string {
  if (typeof bytes !== "number") return "";
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/**
 * The stored content of a `model_artifact` or `dataset` target and, for the engagement owner, the
 * control to hand it over (spec 039). The API decides everything: it stores the bytes only if
 * they are what the target's digest names, once (spec 034). This sends the file unchanged and
 * claims nothing about it. The file stays in the file field until it is sent (the mutation reads
 * it from a ref, so it is not kept as mutation variables) and the field is cleared afterwards.
 */
export function TargetArtefact({
  engagementId,
  target,
  canEdit,
}: {
  engagementId: string;
  target: Target;
  canEdit: boolean;
}) {
  const qc = useQueryClient();
  const field = useRef<HTMLInputElement>(null);
  const pending = useRef<File | null>(null);
  const [chosen, setChosen] = useState(false);
  const forget = () => {
    pending.current = null;
    setChosen(false);
    if (field.current) field.current.value = "";
  };

  const upload = useMutation({
    gcTime: 0,
    mutationFn: () => {
      const file = pending.current;
      if (!file) throw new Error("choose a file first");
      return api.uploadArtefact(engagementId, target.id, file);
    },
    onSettled: forget, // whatever the API answered, the file does not stay in the page
    onSuccess: () => qc.invalidateQueries({ queryKey: ["targets", engagementId] }),
  });

  if (target.has_artefact) {
    return (
      <span className="ml-2 text-xs text-[var(--muted)]" data-testid={`artefact-status-${target.id}`}>
        {size(target.artefact_bytes)}
      </span>
    );
  }
  if (!canEdit) return null;

  return (
    <span className="ml-2 inline-flex flex-wrap items-center gap-2 text-xs text-[var(--muted)]">
      <form
        className="inline-flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const file = field.current?.files?.[0] ?? null;
          if (!file) return;
          pending.current = file;
          upload.mutate();
        }}
      >
        <input
          ref={field}
          aria-label={`content of ${target.id}`}
          className="text-xs"
          type="file"
          // The request in flight carries the file chosen before it: no other can be picked
          // meanwhile, or it would be cleared with that request's answer without being sent.
          disabled={upload.isPending}
          onChange={(e) => {
            upload.reset(); // a refusal was about the previous file
            setChosen(!!e.target.files?.length);
          }}
        />
        <button className={button} disabled={!chosen || upload.isPending}>
          {upload.isPending ? "Uploading…" : "Upload content"}
        </button>
      </form>
      {upload.error && (
        <span className="text-red-400" role="alert">
          Content not stored: {upload.error.message}
        </span>
      )}
    </span>
  );
}
