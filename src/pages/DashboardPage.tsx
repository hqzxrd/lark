import { PinnedAppsList } from "./dashboard/PinnedAppsList";
import { RouteFlowSection } from "./dashboard/RouteFlowSection";
import { TelemetryStrip } from "./dashboard/TelemetryStrip";
import { WarningsBar } from "./dashboard/WarningsBar";

export function DashboardPage() {
  return (
    <div className="flex h-full w-full overflow-y-auto px-6">
      <div className="mx-auto my-auto flex w-full max-w-[700px] flex-col gap-5 py-4">
        <section className="space-y-4">
          <RouteFlowSection />
          <WarningsBar />
          <TelemetryStrip />
        </section>

        <PinnedAppsList />
      </div>
    </div>
  );
}
