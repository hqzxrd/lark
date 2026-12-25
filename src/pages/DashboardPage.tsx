import { isVpnActiveState } from "@/shared/lib/format";
import { PinnedAppsList } from "./dashboard/PinnedAppsList";
import { RouteFlowSection } from "./dashboard/RouteFlowSection";
import { TelemetryStrip } from "./dashboard/TelemetryStrip";
import { useDashboardState } from "./dashboard/useDashboardState";
import { WarningsBar } from "./dashboard/WarningsBar";

export function DashboardPage() {
  const state = useDashboardState();

  const isTunnelActive = isVpnActiveState(state.status.state);
  const showKillSwitchBadge = state.status.killSwitchActive && !state.homeApps.some((a) => a.rule.killSwitch);

  return (
    <div className="flex h-full w-full overflow-y-auto px-6">
      <div className="mx-auto my-auto flex w-full max-w-[700px] flex-col gap-5 py-4">
        <section className="space-y-4">
          <RouteFlowSection
            status={state.status}
            profiles={state.profiles}
            activeProfile={state.activeProfile}
            activeApps={state.activeApps}
            appsTickKey={state.appsTickKey}
            togglingVpn={state.togglingVpn}
            vpnAction={state.vpnAction}
            switchingProfileId={state.switchingProfileId}
            serverFlashing={state.serverFlashing}
            onToggleVpn={() => void state.toggleVpn()}
            onSelectProfile={(profileId) => void state.handleSelectProfile(profileId)}
            onNavigate={state.setPage}
          />

          <WarningsBar
            warnings={state.displayWarnings}
            disablingSysProxy={state.disablingSysProxy}
            disablingUdpOffload={state.disablingUdpOffload}
            onDisableSystemProxy={() => void state.handleDisableSystemProxy()}
            onDisableUdpOffload={() => void state.handleDisableUdpOffload()}
          />

          <TelemetryStrip
            ruDirect={state.settings.ruDirect}
            ruDirectBusy={state.ruDirectBusy}
            applyingChanges={state.applyingChanges}
            showKillSwitchBadge={showKillSwitchBadge}
            onToggleRuDirect={(ruDirect) => void state.handleToggleRuDirect(ruDirect)}
            onNavigate={state.setPage}
          />
        </section>

        <PinnedAppsList
          homeApps={state.homeApps}
          isTunnelActive={isTunnelActive}
          runningProcessesLoaded={state.runningProcessesLoaded}
          busyAppKeys={state.busyAppKeys}
          restartHintKeys={state.restartHintKeys}
          onToggleHomeApp={state.handleToggleHomeApp}
          onNavigate={state.setPage}
        />
      </div>
    </div>
  );
}
