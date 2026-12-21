"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

export type AuditViewTab =
  | "overview"
  | "scripts"
  | "readiness"
  | "journey"
  | "actions";

export interface ToastItem {
  id: number;
  message: string;
}

export interface ActiveAuditMeta {
  token: string;
  domain: string;
  alertCount: number;
  scriptsCount: number;
}

export interface OpticalSettings {
  glassBlur: number;
  displayFont: "Manrope" | "Space Grotesk";
  ambientHalo: boolean;
  reducedMotion: boolean;
}

interface WorkspaceContextValue {
  activeTab: AuditViewTab;
  setActiveTab: (tab: AuditViewTab) => void;
  activeAudit: ActiveAuditMeta | null;
  setActiveAudit: (meta: ActiveAuditMeta | null) => void;
  searchQuery: string;
  setSearchQuery: (q: string) => void;
  searchOpen: boolean;
  setSearchOpen: (open: boolean) => void;
  newAuditOpen: boolean;
  newAuditDefaultUrl: string;
  openNewAuditModal: (defaultUrl?: string) => void;
  closeNewAuditModal: () => void;
  settingsOpen: boolean;
  setSettingsOpen: (open: boolean) => void;
  optical: OpticalSettings;
  updateOptical: (patch: Partial<OpticalSettings>) => void;
  toasts: ToastItem[];
  pushToast: (message: string) => void;
  sweepTick: number;
  triggerSweep: () => void;
  apiOnline: boolean | null;
}

const DEFAULT_OPTICAL: OpticalSettings = {
  glassBlur: 20,
  displayFont: "Manrope",
  ambientHalo: true,
  reducedMotion: false,
};

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export function WorkspaceProvider({
  children,
}: {
  children: React.ReactNode;
}): React.ReactElement {
  const [activeTab, setActiveTabState] = useState<AuditViewTab>("overview");
  const [activeAudit, setActiveAudit] = useState<ActiveAuditMeta | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [newAuditOpen, setNewAuditOpen] = useState(false);
  const [newAuditDefaultUrl, setNewAuditDefaultUrl] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [optical, setOptical] = useState<OpticalSettings>(DEFAULT_OPTICAL);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [sweepTick, setSweepTick] = useState(0);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);

  const triggerSweep = useCallback(() => {
    setSweepTick((prev) => prev + 1);
  }, []);

  const setActiveTab = useCallback((tab: AuditViewTab) => {
    setActiveTabState(tab);
    setSweepTick((prev) => prev + 1);
  }, []);

  const pushToast = useCallback((message: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3400);
  }, []);

  const openNewAuditModal = useCallback((defaultUrl = "") => {
    setNewAuditDefaultUrl(defaultUrl);
    setNewAuditOpen(true);
  }, []);

  const closeNewAuditModal = useCallback(() => {
    setNewAuditOpen(false);
  }, []);

  const updateOptical = useCallback((patch: Partial<OpticalSettings>) => {
    setOptical((prev) => ({ ...prev, ...patch }));
  }, []);

  useEffect(() => {
    if (typeof document === "undefined") return;
    document.documentElement.style.setProperty(
      "--glass-blur",
      `${optical.glassBlur}px`
    );
    document.documentElement.style.setProperty(
      "--font-display",
      optical.displayFont === "Space Grotesk"
        ? 'var(--font-space-grotesk), "Space Grotesk", sans-serif'
        : 'var(--font-manrope), "Manrope", sans-serif'
    );
    document.body.classList.toggle("no-ambient", !optical.ambientHalo);
    document.body.classList.toggle("reduced-motion", optical.reducedMotion);
  }, [optical]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    let cancelled = false;
    async function checkHealth(): Promise<void> {
      try {
        const res = await fetch("/health", { cache: "no-store" });
        if (!cancelled) setApiOnline(res.ok);
      } catch {
        if (!cancelled) setApiOnline(false);
      }
    }
    void checkHealth();
    const interval = setInterval(() => {
      void checkHealth();
    }, 45_000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  // Pointer-tracking glass highlight on .ss-glass surfaces
  useEffect(() => {
    if (typeof window === "undefined") return;
    function handlePointerMove(event: PointerEvent): void {
      const target = event.target as HTMLElement | null;
      const surface = target?.closest<HTMLElement>(".ss-glass");
      if (!surface) return;
      const rect = surface.getBoundingClientRect();
      surface.style.setProperty("--mx", `${event.clientX - rect.left}px`);
      surface.style.setProperty("--my", `${event.clientY - rect.top}px`);
    }
    window.addEventListener("pointermove", handlePointerMove, {
      passive: true,
    });
    return () => window.removeEventListener("pointermove", handlePointerMove);
  }, []);

  const value = useMemo<WorkspaceContextValue>(
    () => ({
      activeTab,
      setActiveTab,
      activeAudit,
      setActiveAudit,
      searchQuery,
      setSearchQuery,
      searchOpen,
      setSearchOpen,
      newAuditOpen,
      newAuditDefaultUrl,
      openNewAuditModal,
      closeNewAuditModal,
      settingsOpen,
      setSettingsOpen,
      optical,
      updateOptical,
      toasts,
      pushToast,
      sweepTick,
      triggerSweep,
      apiOnline,
    }),
    [
      activeTab,
      setActiveTab,
      activeAudit,
      searchQuery,
      searchOpen,
      newAuditOpen,
      newAuditDefaultUrl,
      openNewAuditModal,
      closeNewAuditModal,
      settingsOpen,
      optical,
      updateOptical,
      toasts,
      pushToast,
      sweepTick,
      triggerSweep,
      apiOnline,
    ]
  );

  return (
    <WorkspaceContext.Provider value={value}>
      {children}
    </WorkspaceContext.Provider>
  );
}

const NOOP_CONTEXT: WorkspaceContextValue = {
  activeTab: "overview",
  setActiveTab: () => {},
  activeAudit: null,
  setActiveAudit: () => {},
  searchQuery: "",
  setSearchQuery: () => {},
  searchOpen: false,
  setSearchOpen: () => {},
  newAuditOpen: false,
  newAuditDefaultUrl: "",
  openNewAuditModal: () => {},
  closeNewAuditModal: () => {},
  settingsOpen: false,
  setSettingsOpen: () => {},
  optical: DEFAULT_OPTICAL,
  updateOptical: () => {},
  toasts: [],
  pushToast: () => {},
  sweepTick: 0,
  triggerSweep: () => {},
  apiOnline: null,
};

export function useWorkspace(): WorkspaceContextValue {
  return useContext(WorkspaceContext) ?? NOOP_CONTEXT;
}
