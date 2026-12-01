export const enMessages = {
  appTitle: "Space",
  bootLoading: "Starting local workspace…",
  bootErrorTitle: "Unable to start workspace",
  retry: "Retry",
  cancel: "Cancel",
  close: "Close",
  confirm: "Confirm",
  save: "Save",
  allowOnce: "Allow for Session",
  allowAlways: "Always Allow",
  deny: "Deny",
  copy: "Copy",
  copied: "Copied",
  back: "Back",

  // Onboarding
  onboardingEyebrow: "Private by Default",
  onboardingTitle: "Your encrypted collaborative Space",
  onboardingSubtitle:
    "Files, messages, apps, and keys live on your devices and sync end-to-end without central accounts.",
  createIdentity: "Create Identity",
  createIdentityDesc: "Generate a new device key and encrypted recovery card.",
  joinDevice: "Join Existing Device",
  joinDeviceDesc: "Pair this device with another device already signed in.",
  recoverIdentity: "Recover Identity",
  recoverIdentityDesc: "Restore your account from an encrypted recovery card.",
  openSafeMode: "Safe Mode",
  switchTheme: "Toggle theme",
  switchLanguage: "Language",

  // Create identity flow
  createIdentityTitle: "Create Identity",
  createIdentityStep1Hint:
    "Choose a recovery password to encrypt your offline recovery card. Keep it safe — it is never sent to any server.",
  recoveryPasswordLabel: "Recovery Password",
  recoveryPasswordPlaceholder: "At least 10 characters",
  confirmRecoveryPasswordLabel: "Confirm Recovery Password",
  confirmRecoveryPasswordPlaceholder: "Re-enter recovery password",
  passwordHintLabel: "Password Hint",
  passwordHintPlaceholder: "Optional reminder only you recognize",
  generateEncryptedCard: "Generate Encrypted Card",
  generatingCard: "Encrypting recovery card…",
  passwordsMismatch: "Passwords do not match.",
  passwordTooShort: "Password must be at least 10 characters.",
  cardReadyTitle: "Save Your Recovery Card",
  cardReadySubtitle:
    "Store this armored recovery text somewhere offline before entering your Space. Without it, a lost device cannot be recovered.",
  copyRecoveryText: "Copy Recovery Text",
  downloadRecoveryCard: "Download Card File",
  iHaveSavedIt: "I Have Saved It",
  finishingIdentity: "Initializing workspace…",

  // Join device flow
  joinDeviceTitle: "Join Existing Device",
  pairingBundleLabel: "Pairing Code",
  pairingBundlePlaceholder: "Paste the pairing bundle from your existing device",
  startPairing: "Connect to Device",
  pairingWaiting: "Waiting for approval on your existing device…",

  // Recover identity flow
  recoverIdentityTitle: "Recover Identity",
  recoveryCardArmorLabel: "Encrypted Recovery Card",
  recoveryCardArmorPlaceholder: "Paste armored recovery card text",
  recoverAssistLabel: "Recovery Assist Bundle (Optional)",
  recoverAssistPlaceholder: "Optional peer sync address bundle",
  restoreIdentityAction: "Restore Identity",

  // Permission dialog
  permissionDialogTitle: "Permission Request",
  permissionDialogSubtitle: "{appName} is requesting access to a protected resource.",
  permissionTargetLabel: "Requested Access",
  permissionReasonLabel: "Reason",
  permissionScopeHint: "You can change or revoke this grant anytime in Settings.",

  // Safe Mode
  safeModeBadge: "Safe Mode",
  safeModeTitle: "Workspace Recovery Console",
  safeModeSubtitle:
    "App surfaces are paused. Inspect local storage, repair damaged state, or return to your normal session.",
  safeModeExit: "Return to Normal Session",
  safeModeReclaim: "Reclaim Local Cache",
  safeModeRepair: "Repair Local Storage",
  safeModeStorageUsed: "Local Usage",
  safeModeReclaimable: "Reclaimable Cache",
  safeModeSpacesCount: "Spaces",
  safeModeDeviceId: "Device",
  safeModeUserId: "Account",
  safeModeActionDone: "Action completed.",

  // Version mismatch banner
  updateAvailableTitle: "A newer host version is ready",
  updateAvailableAction: "Reload",

  // Storage & Account Recovery Errors
  storageCorruptTitle: "Local storage needs repair",
  storageBusyTitle: "Workspace is open in another window",
  storageVersionNewerTitle: "Workspace was written by a newer version",
} as const;

export type HostMessageKey = keyof typeof enMessages;
export type HostMessageDict = Record<HostMessageKey, string>;
