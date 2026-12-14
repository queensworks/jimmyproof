import Foundation

/// Pure pre-delete inventory conflict checks and crash-safe clearance transaction
/// shared by JimmyProofApp and unit tests (JP-02 / JP-14 / JP-16).
public enum InventoryRetirement {
    public struct ClearPlan: Codable, Equatable, Sendable {
        public let clearPending: Bool
        public let clearActive: Bool
        public init(clearPending: Bool, clearActive: Bool) {
            self.clearPending = clearPending
            self.clearActive = clearActive
        }
    }

    public enum ClearMarkerState: Equatable, Sendable {
        case absent
        case inProgress(ClearPlan)
        case unreadable
    }

    public enum Conflict: Equatable, Sendable {
        case clearInProgress
        case clearMarkerUnreadable
        case conflictingSameTagIds
        case unreadableActiveIdlessPending
    }

    /// Evaluates inventory BEFORE any DigitalOcean DELETE call.
    /// Returns a `Conflict` when automated deletion must be refused with zero provider deletes.
    public static func preflight(
        activeBox: DeployedBox?,
        pendingBox: PendingBox?,
        activeBoxUnreadable: Bool,
        clearMarker: ClearMarkerState = .absent
    ) -> Conflict? {
        switch clearMarker {
        case .inProgress: return .clearInProgress
        case .unreadable: return .clearMarkerUnreadable
        case .absent: break
        }
        if let active = activeBox, let pending = pendingBox, pending.boxTag == active.boxTag {
            let dropletConflict = pending.dropletId != nil && pending.dropletId != active.dropletId
            let fwConflict = !pending.firewallId.isEmpty && pending.firewallId != active.firewallId
            if dropletConflict || fwConflict {
                return .conflictingSameTagIds
            }
        }
        if activeBoxUnreadable, let pending = pendingBox, pending.dropletId == nil {
            return .unreadableActiveIdlessPending
        }
        return nil
    }

    public enum ResumeError: Error, Equatable, Sendable {
        case stalePlanConflictsWithCurrentInventory
    }

    /// Determines the exact records targeted by confirmed manual clearance.
    /// Revalidates any stored `.inProgress` ClearPlan against current conflicts:
    /// - If a stored plan would leave a conflicting or ID-less pending record behind (e.g. a legacy active-only marker
    ///   while `.unreadableActiveIdlessPending` or `.conflictingSameTagIds` is present), throws
    ///   `ResumeError.stalePlanConflictsWithCurrentInventory` instead of silently expanding scope or executing an unsafe partial clear.
    /// - Only when the user explicitly provides fresh confirmation (`confirmedFreshConflictClear == true`) does it
    ///   return the full conflict plan (`clearPending: true, clearActive: true`).
    public static func resolveClearPlan(
        clearMarker: ClearMarkerState,
        activeBoxUnreadable: Bool,
        pendingBoxUnreadable: Bool,
        inventoryConflictWithoutMarker: Conflict?,
        confirmedFreshConflictClear: Bool = false
    ) throws -> ClearPlan {
        let requiresBoth = (inventoryConflictWithoutMarker == .conflictingSameTagIds)
            || (inventoryConflictWithoutMarker == .unreadableActiveIdlessPending)
        if case .inProgress(let existing) = clearMarker {
            if requiresBoth && (!existing.clearPending || !existing.clearActive) {
                guard confirmedFreshConflictClear else {
                    throw ResumeError.stalePlanConflictsWithCurrentInventory
                }
                return ClearPlan(clearPending: true, clearActive: true)
            }
            return existing
        }
        return ClearPlan(
            clearPending: pendingBoxUnreadable || requiresBoth,
            clearActive: activeBoxUnreadable || requiresBoth
        )
    }

    /// Returns true ONLY when a pending record shares `active.boxTag` and carries no conflicting IDs.
    public static func canClearPendingAlongsideActive(active: DeployedBox, pending: PendingBox) -> Bool {
        pending.boxTag == active.boxTag
            && (pending.dropletId == nil || pending.dropletId == active.dropletId)
            && (pending.firewallId.isEmpty || pending.firewallId == active.firewallId)
    }

    /// Executes crash-safe manual clearance for the exact `plan`:
    /// 1. Persists the typed `ClearPlan` marker BEFORE deleting any inventory record (if any record is targeted).
    /// 2. Deletes pending record BEFORE active record when targeted.
    /// 3. Deletes active record when targeted.
    /// 4. Removes the marker ONLY after all targeted deletes succeed.
    public static func executeCrashSafeClear(
        plan: ClearPlan,
        saveMarker: (ClearPlan) throws -> Void,
        deletePending: () throws -> Void,
        deleteActive: () throws -> Void,
        deleteMarker: () throws -> Void
    ) throws {
        if plan.clearPending || plan.clearActive {
            try saveMarker(plan)
        }
        if plan.clearPending { try deletePending() }
        if plan.clearActive { try deleteActive() }
        try deleteMarker()
    }
}
