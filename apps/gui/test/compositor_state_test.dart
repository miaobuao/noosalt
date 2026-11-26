import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/compositor/compositor_state.dart';

void main() {
  const fullRect = CompositorRect(x: 0, y: 0, width: 1200, height: 800);

  group('Wayland-inspired compositor state machine', () {
    test('enforces controlEpoch, revision, viewportRevision, and forbids bottom + exclusive', () {
      final sm = CompositorStateMachine();
      final ep1 = sm.activateNewWorkbench();
      sm.registerSurface('s1');

      // bottom + exclusive MUST be rejected!
      expect(
        () => sm.commitFrame(
          controlEpoch: ep1,
          nowMs: 1000,
          frame: const CompositorFrame(
            revision: 1,
            viewportRevision: 1,
            surfaces: [
              CompositorSurfacePlacement(surfaceId: 's1', rect: fullRect, visible: true),
            ],
            activeToplevel: 's1',
            keyboardTarget: PreserveFocusProposal(),
            shellLayer: ShellLayer.bottom,
            shellKeyboard: KeyboardInteractivity.exclusive,
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.invalidShellKeyboard,
          ),
        ),
      );

      // Valid frame succeeds.
      sm.commitFrame(
        controlEpoch: ep1,
        nowMs: 1000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's1', rect: fullRect, visible: true),
          ],
          activeToplevel: 's1',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's1'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(sm.seatTarget, 's1');

      // Stale revision rejected.
      expect(
        () => sm.commitFrame(
          controlEpoch: ep1,
          nowMs: 1001,
          frame: const CompositorFrame(
            revision: 1,
            viewportRevision: 1,
            surfaces: [],
            activeToplevel: null,
            keyboardTarget: PreserveFocusProposal(),
            shellLayer: ShellLayer.bottom,
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.staleRevision,
          ),
        ),
      );

      // New DE controlEpoch immediately rejects old DE frames.
      final ep2 = sm.activateNewWorkbench();
      expect(ep2, greaterThan(ep1));
      expect(
        () => sm.commitFrame(
          controlEpoch: ep1,
          nowMs: 1002,
          frame: const CompositorFrame(
            revision: 2,
            viewportRevision: 1,
            surfaces: [],
            activeToplevel: null,
            keyboardTarget: PreserveFocusProposal(),
            shellLayer: ShellLayer.bottom,
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.staleControlEpoch,
          ),
        ),
      );
    });

    test('StaleFocusGrant blocks late window focus stealing; preserve retries cleanly', () {
      final sm = CompositorStateMachine();
      final ep = sm.activateNewWorkbench();
      sm.registerSurface('s-files');
      sm.registerSurface('s-notes');
      sm.registerSurface('s-late');

      // Initial layout: s-files and s-notes visible, Seat focused on s-files.
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-files', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-notes', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-files',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-files'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(sm.seatTarget, 's-files');

      // Targeted grant issued for s-late at current epoch.
      final grant = sm.issueTargetedGrant('s-late', nowMs: 1100);

      // Before commitFrame arrives, user clicks s-notes -> external focus advances seatInteractionEpoch!
      expect(sm.observeExternalFocus('s-notes'), isTrue);
      expect(sm.seatTarget, 's-notes');

      // Late commitFrame attempting to consume stale grant MUST fail with StaleFocusGrant!
      expect(
        () => sm.commitFrame(
          controlEpoch: ep,
          nowMs: 1200,
          frame: CompositorFrame(
            revision: 2,
            viewportRevision: 1,
            surfaces: const [
              CompositorSurfacePlacement(surfaceId: 's-files', rect: fullRect, visible: true),
              CompositorSurfacePlacement(surfaceId: 's-notes', rect: fullRect, visible: true),
              CompositorSurfacePlacement(surfaceId: 's-late', rect: fullRect, visible: true),
            ],
            activeToplevel: 's-late',
            keyboardTarget: ActivateSurfaceProposal(
              targetSurfaceId: 's-late',
              grantId: grant.id,
            ),
            shellLayer: ShellLayer.bottom,
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.staleFocusGrant,
          ),
        ),
      );

      // DE retries with PreserveFocusProposal -> s-late mounts visibly while s-notes keeps focus!
      final retry = sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1205,
        frame: const CompositorFrame(
          revision: 3,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-files', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-notes', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-late', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-late',
          keyboardTarget: PreserveFocusProposal(),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(retry.seatTarget, 's-notes');
    });

    test('Dormant dual-pane resume only marks authorized activate target focusEligible', () {
      final sm = CompositorStateMachine();
      final ep = sm.activateNewWorkbench();
      sm.registerSurface('s-primary', state: SurfaceLifecycleState.dormant);
      sm.registerSurface('s-secondary', state: SurfaceLifecycleState.dormant);

      // Seat is on workbench -> DE activates s-primary while also revealing s-secondary.
      final out = sm.commitFrame(
        controlEpoch: ep,
        nowMs: 2000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-primary', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-secondary', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-primary',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-primary'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(out.seatTarget, CompositorStateMachine.seatWorkbench);
      final primaryReq = out.dormantResumesRequested.firstWhere((r) => r.surfaceId == 's-primary');
      final secondaryReq = out.dormantResumesRequested.firstWhere((r) => r.surfaceId == 's-secondary');
      expect(primaryReq.focusEligible, isTrue);
      expect(secondaryReq.focusEligible, isFalse, reason: 'secondary pane must never steal focus');
    });

    test('overlaySession immutability, preOverlayFocusTarget recovery, hostModal lock, dead focus recovery & drag conclusion', () {
      final sm = CompositorStateMachine();
      final ep = sm.activateNewWorkbench();
      sm.registerSurface('s-a');
      sm.registerSurface('s-b');

      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-a',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-a'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(sm.seatTarget, 's-a');

      // Unauthorized bottom -> overlay without grant while s-a holds Seat MUST fail.
      expect(
        () => sm.commitFrame(
          controlEpoch: ep,
          nowMs: 1010,
          frame: const CompositorFrame(
            revision: 2,
            viewportRevision: 1,
            surfaces: [
              CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
              CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
            ],
            activeToplevel: 's-a',
            keyboardTarget: WorkbenchOverlayFocusProposal(),
            shellLayer: ShellLayer.overlay,
            overlaySession: OverlaySessionSpec(
              sessionId: 'ov-1',
              kind: OverlaySessionKind.menu,
            ),
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.unauthorizedFocusProposal,
          ),
        ),
      );

      // Authorized bottom -> overlay via WorkbenchInteractive grant (Cmd+K) records preOverlayFocusTarget = s-a.
      final kGrant = sm.issueWorkbenchInteractiveGrant(nowMs: 1020);
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1025,
        frame: CompositorFrame(
          revision: 2,
          viewportRevision: 1,
          surfaces: const [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-a',
          keyboardTarget: const WorkbenchOverlayFocusProposal(),
          shellLayer: ShellLayer.overlay,
          overlaySession: OverlaySessionSpec(
            sessionId: 'ov-1',
            kind: OverlaySessionKind.menu,
            grantId: kGrant.id,
          ),
        ),
      );
      expect(sm.preOverlayFocusTarget, 's-a');

      // Tampering sessionId/kind on overlay -> overlay frame MUST be rejected!
      expect(
        () => sm.commitFrame(
          controlEpoch: ep,
          nowMs: 1030,
          frame: const CompositorFrame(
            revision: 3,
            viewportRevision: 1,
            surfaces: [
              CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            ],
            activeToplevel: 's-a',
            keyboardTarget: WorkbenchOverlayFocusProposal(),
            shellLayer: ShellLayer.overlay,
            overlaySession: OverlaySessionSpec(
              sessionId: 'ov-1',
              kind: OverlaySessionKind.drag,
            ),
          ),
        ),
        throwsA(
          isA<CommitFrameException>().having(
            (e) => e.code,
            'code',
            CommitFrameErrorCode.invalidOverlaySession,
          ),
        ),
      );

      // Active overlay -> bottom (preserve) restores live visible preOverlayFocusTarget s-a!
      final closeOut = sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1040,
        frame: const CompositorFrame(
          revision: 3,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-b',
          keyboardTarget: PreserveFocusProposal(),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(closeOut.seatTarget, 's-a');

      // Unilateral hide of live focused s-a under Preserve falls back ONLY to workbench (never s-b)!
      final hideOut = sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1050,
        frame: const CompositorFrame(
          revision: 4,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: false),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-b',
          keyboardTarget: PreserveFocusProposal(),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(hideOut.seatTarget, CompositorStateMachine.seatWorkbench);

      // Host modal locks Seat to "host" and restores only on exitHostModal; lock clears pending targets.
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1060,
        frame: const CompositorFrame(
          revision: 5,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-b',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-b'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(sm.seatTarget, 's-b');
      sm.enterHostModal();
      expect(sm.seatTarget, CompositorStateMachine.seatHost);
      expect(sm.canInitiateHostOperation('s-b'), isFalse);
      expect(sm.exitHostModal(), 's-b');

      // Crash-loop circuit breaker trips on 2nd abnormal exit within 30s.
      expect(sm.recordWorkbenchCrash(10000), isFalse);
      expect(sm.recordWorkbenchCrash(25000), isTrue);
    });

    test('two-level back arbitration routes focusedApp -> workbench -> systemOs', () {
      final sm = CompositorStateMachine();
      final ep = sm.activateNewWorkbench();
      sm.registerSurface('s-app');
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-app', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-app',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-app'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      sm.setAppCanGoBack('s-app', true);
      sm.setWorkbenchCanHandleBack(true);
      expect(sm.arbitrateSystemBack(), BackDispatchTarget.focusedApp);

      sm.setAppCanGoBack('s-app', false);
      expect(sm.arbitrateSystemBack(), BackDispatchTarget.workbench);

      sm.setWorkbenchCanHandleBack(false);
      expect(sm.arbitrateSystemBack(), BackDispatchTarget.systemOs);
    });

    test('observeExternalFocus allows visible split-pane switching but blocks overlay and host modal steals', () {
      final sm = CompositorStateMachine();
      final ep = sm.activateNewWorkbench();
      sm.registerSurface('s-a');
      sm.registerSurface('s-b');
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1000,
        frame: const CompositorFrame(
          revision: 1,
          viewportRevision: 1,
          surfaces: [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-a',
          keyboardTarget: ActivateSurfaceProposal(targetSurfaceId: 's-a'),
          shellLayer: ShellLayer.bottom,
        ),
      );
      expect(sm.seatTarget, 's-a');

      // Direct iframe-to-iframe focus transition in bottom layer updates Seat and bumps epoch.
      final epochBefore = sm.seatInteractionEpoch;
      expect(sm.observeExternalFocus('s-b'), isTrue);
      expect(sm.seatTarget, 's-b');
      expect(sm.seatInteractionEpoch, greaterThan(epochBefore));

      // Duplicate observation for the already-focused surface is a no-op.
      expect(sm.observeExternalFocus('s-b'), isFalse);

      // While an exclusive overlay session is active, child surfaces cannot steal focus.
      final wbGrant = sm.issueWorkbenchInteractiveGrant(nowMs: 1010);
      sm.commitFrame(
        controlEpoch: ep,
        nowMs: 1015,
        frame: CompositorFrame(
          revision: 2,
          viewportRevision: 1,
          surfaces: const [
            CompositorSurfacePlacement(surfaceId: 's-a', rect: fullRect, visible: true),
            CompositorSurfacePlacement(surfaceId: 's-b', rect: fullRect, visible: true),
          ],
          activeToplevel: 's-b',
          keyboardTarget: const WorkbenchOverlayFocusProposal(),
          shellLayer: ShellLayer.overlay,
          shellKeyboard: KeyboardInteractivity.exclusive,
          overlaySession: OverlaySessionSpec(
            sessionId: 'ov-1',
            kind: OverlaySessionKind.menu,
            grantId: wbGrant.id,
          ),
        ),
      );
      expect(sm.seatTarget, CompositorStateMachine.seatWorkbench);
      expect(sm.observeExternalFocus('s-a'), isFalse);
      expect(sm.seatTarget, CompositorStateMachine.seatWorkbench);

      // While a host modal is active, neither workbench nor child surfaces can steal focus.
      sm.enterHostModal();
      expect(sm.seatTarget, CompositorStateMachine.seatHost);
      expect(sm.observeExternalFocus(CompositorStateMachine.seatWorkbench), isFalse);
      expect(sm.observeExternalFocus('s-a'), isFalse);
      expect(sm.seatTarget, CompositorStateMachine.seatHost);
    });
  });
}
