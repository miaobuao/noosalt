let pswpRuntimePromise: Promise<typeof import("photoswipe")> | null = null;

export function loadPhotoSwipeRuntime(): Promise<typeof import("photoswipe")> {
  if (!pswpRuntimePromise) {
    const pending = Promise.all([
      import("photoswipe"),
      import("photoswipe/style.css"),
    ])
      .then(([mod]) => mod)
      .catch((err) => {
        if (pswpRuntimePromise === pending) {
          pswpRuntimePromise = null;
        }
        throw err;
      });
    pswpRuntimePromise = pending;
  }
  return pswpRuntimePromise;
}
