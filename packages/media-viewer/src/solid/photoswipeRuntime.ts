let pswpRuntimePromise: Promise<typeof import("photoswipe")> | null = null;

export function loadPhotoSwipeRuntime(): Promise<typeof import("photoswipe")> {
  if (!pswpRuntimePromise) {
    pswpRuntimePromise = Promise.all([
      import("photoswipe"),
      import("photoswipe/style.css"),
    ]).then(([mod]) => mod);
  }
  return pswpRuntimePromise;
}
