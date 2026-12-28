//
//  OperationEntitlements.swift
//  SideStore
//
//  Created by Magesh K on 30/07/26.
//  Copyright © 2026 AltStore. All rights reserved.
//

import Foundation
import SideSign

struct OperationEntitlements {
    static let increasedMemoryLimitKey = "com.apple.developer.kernel.increased-memory-limit"

    static var defaultAdditionalEntitlements: [ALTEntitlement: any Sendable] {
        currentAdditionalEntitlements
    }

    static var currentAdditionalEntitlements: [ALTEntitlement: any Sendable] {
        var entitlements: [ALTEntitlement: any Sendable] = [
            .increasedDebuggingMemoryLimit  : ALTEntitlement.increasedDebuggingMemoryLimit,
            .extendedVirtualAddressing      : ALTEntitlement.extendedVirtualAddressing
        ]

        if UserDefaults.standard.isMemoryIncreaseEnabled {
            entitlements[.increasedMemoryLimit] = true
        }

        return entitlements
    }
}
