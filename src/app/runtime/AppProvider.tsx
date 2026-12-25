import { type ReactNode, useEffect, useState } from "react";
import { AppRuntime } from "./AppRuntime";
import { AppRuntimeContext } from "./hooks";
import { ToastViewport } from "./ToastViewport";

export function AppProvider({ children }: { children: ReactNode }) {
  const [runtime] = useState(() => new AppRuntime());

  useEffect(() => runtime.mount(), [runtime]);

  return (
    <AppRuntimeContext.Provider value={runtime}>
      {children}
      <ToastViewport />
    </AppRuntimeContext.Provider>
  );
}
