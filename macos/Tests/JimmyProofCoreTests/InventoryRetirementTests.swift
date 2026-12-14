import XCTest
@testable import JimmyProofCore

final class InventoryRetirementTests: XCTestCase {
    private struct InjectedFailure: Error {}

    private func makeActive(dropletId: UInt64 = 100, fwId: String = "fw-100", tag: String = "jp-box-1") -> DeployedBox {
        DeployedBox(dropletId: dropletId, firewallId: fwId, boxTag: tag, dropletName: "jimmyproof-nyc3-1", region: "nyc3", publicIpv4: "203.0.113.10", accountUuid: "owner-1", teamUuid: nil)
    }

    private func makePending(dropletId: UInt64?, fwId: String, tag: String = "jp-box-1") -> PendingBox {
        PendingBox(boxTag: tag, dropletName: "jimmyproof-nyc3-1", dropletId: dropletId, firewallId: fwId, region: "nyc3", accountUuid: "owner-1", teamUuid: nil)
    }

    func testConflictingSameTagDropletIdBlocksBeforeAnyDelete() {
        let active = makeActive(dropletId: 100, fwId: "fw-100", tag: "jp-tag-a")
        let pending = makePending(dropletId: 200, fwId: "fw-100", tag: "jp-tag-a")
        XCTAssertEqual(
            InventoryRetirement.preflight(activeBox: active, pendingBox: pending, activeBoxUnreadable: false),
            .conflictingSameTagIds
        )
        XCTAssertFalse(InventoryRetirement.canClearPendingAlongsideActive(active: active, pending: pending))
    }

    func testConflictingSameTagFirewallIdBlocksBeforeAnyDelete() {
        let active = makeActive(dropletId: 100, fwId: "fw-100", tag: "jp-tag-a")
        let pending = makePending(dropletId: 100, fwId: "fw-999", tag: "jp-tag-a")
        XCTAssertEqual(
            InventoryRetirement.preflight(activeBox: active, pendingBox: pending, activeBoxUnreadable: false),
            .conflictingSameTagIds
        )
        XCTAssertFalse(InventoryRetirement.canClearPendingAlongsideActive(active: active, pending: pending))
    }

    func testUnreadableActiveWithIdlessPendingBlocksBeforeAnyDelete() {
        let pending = makePending(dropletId: nil, fwId: "fw-100", tag: "jp-tag-a")
        XCTAssertEqual(
            InventoryRetirement.preflight(activeBox: nil, pendingBox: pending, activeBoxUnreadable: true),
            .unreadableActiveIdlessPending
        )
    }

    func testUnreadableActiveWithAuthoritativePendingIdAllowsPendingDestroy() {
        let pending = makePending(dropletId: 200, fwId: "fw-200", tag: "jp-tag-a")
        XCTAssertNil(InventoryRetirement.preflight(activeBox: nil, pendingBox: pending, activeBoxUnreadable: true))
    }

    func testMatchingSameTagPromotionCrashAllowsCleanRetirement() {
        let active = makeActive(dropletId: 100, fwId: "fw-100", tag: "jp-tag-a")
        let pending = makePending(dropletId: 100, fwId: "fw-100", tag: "jp-tag-a")
        XCTAssertNil(InventoryRetirement.preflight(activeBox: active, pendingBox: pending, activeBoxUnreadable: false))
        XCTAssertTrue(InventoryRetirement.canClearPendingAlongsideActive(active: active, pending: pending))
    }

    func testBothRecordsClearCrashRecoveryBlocksAutomatedDeletes() throws {
        var log: [String] = []
        var marker: InventoryRetirement.ClearMarkerState = .absent
        var pendingData: Data? = Data("{\"pending\":1}".utf8)
        var activeData: Data? = Data("{\"active\":1}".utf8)

        let plan = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: .conflictingSameTagIds)
        XCTAssertEqual(plan, .init(clearPending: true, clearActive: true))

        XCTAssertThrowsError(try InventoryRetirement.executeCrashSafeClear(
            plan: plan,
            saveMarker: { marker = .inProgress($0); log.append("saveMarker") },
            deletePending: { pendingData = nil; log.append("deletePending") },
            deleteActive: { log.append("deleteActiveFail"); throw InjectedFailure() },
            deleteMarker: { marker = .absent; log.append("deleteMarker") }
        ))
        XCTAssertEqual(log, ["saveMarker", "deletePending", "deleteActiveFail"])
        XCTAssertEqual(marker, .inProgress(plan))
        XCTAssertNil(pendingData)
        XCTAssertNotNil(activeData)
        XCTAssertEqual(InventoryRetirement.preflight(activeBox: makeActive(), pendingBox: nil, activeBoxUnreadable: false, clearMarker: marker), .clearInProgress)

        let resumed = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(resumed, plan)
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: resumed,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingData = nil },
            deleteActive: { activeData = nil },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertNil(pendingData)
        XCTAssertNil(activeData)
    }

    func testUnreadableActiveWithIdlessPendingClearsBothAndPreventsTagNameBurn() throws {
        var marker: InventoryRetirement.ClearMarkerState = .absent
        var pendingBox: PendingBox? = makePending(dropletId: nil, fwId: "fw-100", tag: "jp-tag-a")
        var activeUnreadable = true

        // 1. Initial Burn is blocked (zero provider deletes)
        let baseConflict = InventoryRetirement.preflight(activeBox: nil, pendingBox: pendingBox, activeBoxUnreadable: activeUnreadable, clearMarker: marker)
        XCTAssertEqual(baseConflict, .unreadableActiveIdlessPending)

        // 2. Manual clearance carries the FULL conflict into the durable ClearPlan (both pending & active)
        let plan = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: activeUnreadable, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: baseConflict)
        XCTAssertEqual(plan, .init(clearPending: true, clearActive: true))

        // 3. Inject failure after pending delete, before active delete -> pending is gone, marker blocks Burn
        XCTAssertThrowsError(try InventoryRetirement.executeCrashSafeClear(
            plan: plan,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingBox = nil },
            deleteActive: { throw InjectedFailure() },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertNil(pendingBox)
        XCTAssertTrue(activeUnreadable)
        XCTAssertEqual(InventoryRetirement.preflight(activeBox: nil, pendingBox: pendingBox, activeBoxUnreadable: activeUnreadable, clearMarker: marker), .clearInProgress)

        // 4. Resumed clearance finishes deleting unreadable active and clears marker; zero surviving ID-less pending record
        let resumed = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: activeUnreadable, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(resumed, plan)
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: resumed,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingBox = nil },
            deleteActive: { activeUnreadable = false },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertNil(pendingBox)
        XCTAssertFalse(activeUnreadable)
    }

    func testStaleActiveOnlyMarkerUpgradeBlocksUnsafeResumeUntilFreshConfirmation() throws {
        // Legacy/stale active-only marker saved while active is unreadable AND an ID-less pending record exists.
        var marker: InventoryRetirement.ClearMarkerState = .inProgress(.init(clearPending: false, clearActive: true))
        var pendingBox: PendingBox? = makePending(dropletId: nil, fwId: "fw-100", tag: "jp-tag-a")
        var activeUnreadable = true

        let baseConflict = InventoryRetirement.preflight(activeBox: nil, pendingBox: pendingBox, activeBoxUnreadable: activeUnreadable, clearMarker: .absent)
        XCTAssertEqual(baseConflict, .unreadableActiveIdlessPending)

        // 1. Resume WITHOUT fresh confirmation MUST throw (never silently expand scope, never execute unsafe active-only delete).
        XCTAssertThrowsError(try InventoryRetirement.resolveClearPlan(
            clearMarker: marker,
            activeBoxUnreadable: activeUnreadable,
            pendingBoxUnreadable: false,
            inventoryConflictWithoutMarker: baseConflict,
            confirmedFreshConflictClear: false
        )) { err in
            XCTAssertEqual(err as? InventoryRetirement.ResumeError, .stalePlanConflictsWithCurrentInventory)
        }
        // Both records untouched, Burn still blocked.
        XCTAssertNotNil(pendingBox)
        XCTAssertTrue(activeUnreadable)
        XCTAssertEqual(InventoryRetirement.preflight(activeBox: nil, pendingBox: pendingBox, activeBoxUnreadable: activeUnreadable, clearMarker: marker), .clearInProgress)

        // 2. After fresh explicit confirmation, plan upgrades to clear BOTH (pending first, then active).
        let freshPlan = try InventoryRetirement.resolveClearPlan(
            clearMarker: marker,
            activeBoxUnreadable: activeUnreadable,
            pendingBoxUnreadable: false,
            inventoryConflictWithoutMarker: baseConflict,
            confirmedFreshConflictClear: true
        )
        XCTAssertEqual(freshPlan, .init(clearPending: true, clearActive: true))
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: freshPlan,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingBox = nil },
            deleteActive: { activeUnreadable = false },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertNil(pendingBox)
        XCTAssertFalse(activeUnreadable)
    }

    func testPendingOnlyClearCrashRecoveryPreservesHealthyActiveRecordByteIdentically() throws {
        let originalActive = Data("{\"healthy_active\":100,\"tag\":\"jp-keep\"}".utf8)
        let activeData: Data? = originalActive
        var pendingData: Data? = Data("corrupt-pending".utf8)
        var marker: InventoryRetirement.ClearMarkerState = .absent

        let plan = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: true, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(plan, .init(clearPending: true, clearActive: false))

        XCTAssertThrowsError(try InventoryRetirement.executeCrashSafeClear(
            plan: plan,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { throw InjectedFailure() },
            deleteActive: { XCTFail("must never touch active record") },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(activeData, originalActive)
        XCTAssertEqual(marker, .inProgress(plan))

        let resumed1 = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(resumed1, .init(clearPending: true, clearActive: false))
        XCTAssertThrowsError(try InventoryRetirement.executeCrashSafeClear(
            plan: resumed1,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingData = nil },
            deleteActive: { XCTFail("must never touch active record") },
            deleteMarker: { throw InjectedFailure() }
        ))
        XCTAssertEqual(activeData, originalActive)
        XCTAssertNil(pendingData)

        let resumed2 = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(resumed2, .init(clearPending: true, clearActive: false))
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: resumed2,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { pendingData = nil },
            deleteActive: { XCTFail("must never touch active record") },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertEqual(activeData, originalActive)
    }

    func testActiveOnlyClearCrashRecoveryPreservesHealthyPendingRecordByteIdentically() throws {
        let originalPending = Data("{\"healthy_pending\":200}".utf8)
        let pendingData: Data? = originalPending
        var activeData: Data? = Data("corrupt-active".utf8)
        var marker: InventoryRetirement.ClearMarkerState = .absent

        let plan = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: true, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(plan, .init(clearPending: false, clearActive: true))

        XCTAssertThrowsError(try InventoryRetirement.executeCrashSafeClear(
            plan: plan,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { XCTFail("must never touch pending record") },
            deleteActive: { throw InjectedFailure() },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(pendingData, originalPending)

        let resumed = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(resumed, .init(clearPending: false, clearActive: true))
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: resumed,
            saveMarker: { marker = .inProgress($0) },
            deletePending: { XCTFail("must never touch pending record") },
            deleteActive: { activeData = nil },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertNil(activeData)
        XCTAssertEqual(pendingData, originalPending)
    }

    func testUnreadableClearMarkerBlocksAutomatedBurnAndPreservesHealthyRecordsOnClear() throws {
        let originalActive = Data("{\"healthy_active\":100}".utf8)
        let originalPending = Data("{\"healthy_pending\":200}".utf8)
        let activeData: Data? = originalActive
        let pendingData: Data? = originalPending
        var marker: InventoryRetirement.ClearMarkerState = .unreadable

        XCTAssertEqual(
            InventoryRetirement.preflight(activeBox: makeActive(), pendingBox: makePending(dropletId: 200, fwId: "fw-200", tag: "jp-other"), activeBoxUnreadable: false, clearMarker: marker),
            .clearMarkerUnreadable
        )
        let plan = try InventoryRetirement.resolveClearPlan(clearMarker: marker, activeBoxUnreadable: false, pendingBoxUnreadable: false, inventoryConflictWithoutMarker: nil)
        XCTAssertEqual(plan, .init(clearPending: false, clearActive: false))
        XCTAssertNoThrow(try InventoryRetirement.executeCrashSafeClear(
            plan: plan,
            saveMarker: { _ in XCTFail("no-op clear plan should not rewrite marker") },
            deletePending: { XCTFail("must not erase healthy pending record") },
            deleteActive: { XCTFail("must not erase healthy active record") },
            deleteMarker: { marker = .absent }
        ))
        XCTAssertEqual(marker, .absent)
        XCTAssertEqual(activeData, originalActive)
        XCTAssertEqual(pendingData, originalPending)
    }
}
