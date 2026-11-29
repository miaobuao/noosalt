import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/host/host_gateway_impl.dart';
import 'package:gui/src/rust/api/dto.dart';

SpaceSummaryDto _space({
  required int memberCount,
  required bool cryptoReady,
  MemberRoleDto? role = MemberRoleDto.owner,
  bool isPersonal = false,
}) {
  return SpaceSummaryDto(
    spaceHex: 'aa' * 32,
    domainHex: 'bb' * 32,
    rootResourceHex: 'cc' * 32,
    name: 'Team Space',
    ownerHex: 'dd' * 32,
    role: role,
    memberCount: BigInt.from(memberCount),
    cryptoReady: cryptoReady,
    isPersonal: isPersonal,
  );
}

DomainSyncProgressDto _progress(DomainSyncPhaseDto phase) {
  return DomainSyncProgressDto(
    domainHex: 'bb' * 32,
    phase: phase,
    metaDone: BigInt.zero,
    metaTotal: BigInt.zero,
    filesDone: BigInt.zero,
    filesTotal: BigInt.zero,
    bytesDone: BigInt.zero,
    bytesTotal: BigInt.zero,
  );
}

void main() {
  test('mapSpaceSummary forwards real memberCount and role/write flags', () {
    final mapped = HostGatewayImpl.mapSpaceSummary(
      _space(memberCount: 5, cryptoReady: true, role: MemberRoleDto.editor),
      null,
    );
    expect(mapped.memberCount, 5);
    expect(mapped.role, 'Editor');
    expect(mapped.canWrite, isTrue);
    expect(mapped.syncState, 'synced');

    final viewer = HostGatewayImpl.mapSpaceSummary(
      _space(memberCount: 2, cryptoReady: true, role: MemberRoleDto.viewer),
      null,
    );
    expect(viewer.memberCount, 2);
    expect(viewer.role, 'Viewer');
    expect(viewer.canWrite, isFalse);
  });

  test('mapSpaceSummary maps sync progress phases and cryptoReady honestly', () {
    expect(
      HostGatewayImpl.mapSpaceSummary(
        _space(memberCount: 3, cryptoReady: false),
        null,
      ).syncState,
      'syncing',
    );
    expect(
      HostGatewayImpl.mapSpaceSummary(
        _space(memberCount: 3, cryptoReady: true),
        _progress(DomainSyncPhaseDto.idle),
      ).syncState,
      'synced',
    );
    expect(
      HostGatewayImpl.mapSpaceSummary(
        _space(memberCount: 3, cryptoReady: false),
        _progress(DomainSyncPhaseDto.idle),
      ).syncState,
      'syncing',
    );
    for (final phase in const [
      DomainSyncPhaseDto.connecting,
      DomainSyncPhaseDto.syncingMetadata,
      DomainSyncPhaseDto.syncingBodies,
    ]) {
      expect(
        HostGatewayImpl.mapSpaceSummary(
          _space(memberCount: 3, cryptoReady: true),
          _progress(phase),
        ).syncState,
        'syncing',
        reason: 'phase=$phase',
      );
    }
    for (final phase in const [
      DomainSyncPhaseDto.waitingPeer,
      DomainSyncPhaseDto.waitingHost,
    ]) {
      expect(
        HostGatewayImpl.mapSpaceSummary(
          _space(memberCount: 3, cryptoReady: true),
          _progress(phase),
        ).syncState,
        'offline',
        reason: 'phase=$phase',
      );
    }
  });
}
