import AppKit
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation
import Security

struct PromptButtonInfo: Codable {
    let title: String
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct RectInfo: Codable {
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct DetectedPromptInfo: Codable {
    let kind: String
    let ownerName: String
    let windowTitle: String
    let pid: Int32
    let bounds: RectInfo
    let buttons: [PromptButtonInfo]
    let requiresElevatedBackend: Bool
}

struct PromptInspectionPayload: Codable {
    let source: String
    let available: Bool
    let hasProtectedPrompt: Bool
    let prompts: [DetectedPromptInfo]
    let error: String?
}

struct FocusInspectionPayload: Codable {
    let available: Bool
    let frontmostApp: String
    let frontmostPid: Int32
    let focusedRole: String
    let isSecureTextField: Bool
    let ownedByProtectedAuth: Bool
    let verifiedCodeSignature: Bool
    let signingIdentifier: String?
    let error: String?
}

enum AccessibilityInspector {
    private static let protectedAuthIdentifiers: Set<String> = [
        "com.apple.SecurityAgent",
        "com.apple.loginwindow",
        "com.apple.CoreServicesUIAgent",
        "com.apple.UserNotificationCenter",
        "com.apple.LocalAuthenticationUIAgent",
        "com.apple.LocalAuthenticationRemoteService",
        "com.apple.CoreAuthUI",
        "com.apple.AuthenticationServicesAgent",
    ]

    private static let promptKindsByIdentifier: [String: String] = [
        "com.apple.SecurityAgent": "security-agent",
        "com.apple.CoreServicesUIAgent": "tcc-consent",
        "com.apple.UserNotificationCenter": "tcc-consent",
        "com.apple.universalAccessAuthWarn": "tcc-consent",
        "com.apple.CoreAuthUI": "security-agent",
        "com.apple.LocalAuthenticationUIAgent": "security-agent",
        "com.apple.LocalAuthenticationRemoteService": "security-agent",
        "com.apple.AuthenticationServicesAgent": "security-agent",
        "com.apple.loginwindow": "loginwindow",
        "com.apple.settings.PrivacySecurity.extension": "system-settings-privacy",
    ]

    private static let chromeOwners: Set<String> = [
        "Window Server",
        "Wallpaper",
        "Dock",
        "Control Center",
        "Notification Center",
    ]

    /// Resolves a PID to a Security.framework `SecCode` and validates it against the
    /// Apple platform anchor plus a verified signing identifier and system path.
    /// Returns `(false, nil)` on any error (fail closed).
    private static func verifyAppleSignedProcess(pid: pid_t) -> (verified: Bool, identifier: String?) {
        guard pid > 0 else { return (false, nil) }

        var pathBuffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let pathLen = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
        guard pathLen > 0 else { return (false, nil) }
        let executablePath = String(cString: pathBuffer)
        guard executablePath.hasPrefix("/System/Library/") else { return (false, nil) }

        var secCode: SecCode?
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &secCode) == errSecSuccess,
              let code = secCode
        else {
            return (false, nil)
        }

        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess,
              let req = requirement
        else {
            return (false, nil)
        }

        guard SecCodeCheckValidity(code, SecCSFlags(rawValue: UInt32(kSecCSStrictValidate)), req) == errSecSuccess else {
            return (false, nil)
        }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let sCode = staticCode
        else {
            return (false, nil)
        }

        var info: CFDictionary?
        guard SecCodeCopySigningInformation(sCode, SecCSFlags(rawValue: UInt32(kSecCSSigningInformation)), &info) == errSecSuccess,
              let infoDict = info as? [String: Any],
              let identifier = infoDict[kSecCodeInfoIdentifier as String] as? String,
              !identifier.isEmpty
        else {
            return (false, nil)
        }

        return (true, identifier)
    }

    /// Returns the window number of the Privacy & Security page while System Settings is showing it.
    ///
    /// Measured on macOS 15.7.4 (2026-12-22): each visit to a page creates a window owned by that
    /// page's own process, and windows of earlier pages can linger. The newest one is visible.
    private static func visiblePrivacyPage(in windows: [[String: Any]]) -> Int? {
        let settingsApp = "/System/Applications/System Settings.app/"
        let extensions = "/System/Library/ExtensionKit/Extensions/"
        var pathCache: [pid_t: String] = [:]
        var settingsOnScreen = false
        var pages: [(number: Int, width: Double, path: String)] = []

        for win in windows {
            guard let pid = win[kCGWindowOwnerPID as String] as? pid_t,
                  let number = win[kCGWindowNumber as String] as? Int,
                  let bounds = win[kCGWindowBounds as String] as? [String: Any],
                  let width = (bounds["Width"] as? NSNumber)?.doubleValue, width > 80,
                  let height = (bounds["Height"] as? NSNumber)?.doubleValue, height > 40
            else { continue }
            let path = pathCache[pid]
                ?? NSRunningApplication(processIdentifier: pid)?.executableURL?.path ?? ""
            pathCache[pid] = path
            if path.contains(".appex/"), path.hasPrefix(extensions) || path.hasPrefix(settingsApp) {
                pages.append((number, width, path))
            } else if path.hasPrefix(settingsApp), win[kCGWindowIsOnscreen as String] as? Bool == true {
                settingsOnScreen = true
            }
        }

        pages.sort { $0.number > $1.number }
        guard settingsOnScreen,
              let privacy = pages.first(where: { $0.path.hasPrefix(extensions + "SecurityPrivacyExtension.appex/") }),
              pages.first(where: { $0.width == privacy.width })?.number == privacy.number
        else { return nil }
        return privacy.number
    }

    static func inspect(includeButtons: Bool = true) -> PromptInspectionPayload {
        guard let windowList = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] else {
            return PromptInspectionPayload(
                source: "t3nokvm-macos-helper",
                available: false,
                hasProtectedPrompt: false,
                prompts: [],
                error: "CGWindowListCopyWindowInfo returned nil"
            )
        }

        var prompts: [DetectedPromptInfo] = []
        var buttonCache: [pid_t: [PromptButtonInfo]] = [:]
        var verificationCache: [pid_t: (verified: Bool, identifier: String?)] = [:]

        let privacyPage = visiblePrivacyPage(in: windowList)

        for win in windowList {
            guard win[kCGWindowIsOnscreen as String] as? Bool == true
                || (privacyPage != nil && win[kCGWindowNumber as String] as? Int == privacyPage)
            else { continue }
            let owner = win[kCGWindowOwnerName as String] as? String ?? ""
            let title = win[kCGWindowName as String] as? String ?? ""
            let layer = win[kCGWindowLayer as String] as? Int ?? 0
            let pid = pid_t(win[kCGWindowOwnerPID as String] as? Int32 ?? 0)
            guard pid > 0 else { continue }

            guard let boundsDict = win[kCGWindowBounds as String] as? [String: Any],
                  let x = (boundsDict["X"] as? NSNumber)?.doubleValue,
                  let y = (boundsDict["Y"] as? NSNumber)?.doubleValue,
                  let width = (boundsDict["Width"] as? NSNumber)?.doubleValue,
                  let height = (boundsDict["Height"] as? NSNumber)?.doubleValue,
                  width > 80, height > 40
            else {
                continue
            }

            let identity: (verified: Bool, identifier: String?)
            if let cached = verificationCache[pid] {
                identity = cached
            } else {
                identity = verifyAppleSignedProcess(pid: pid)
                verificationCache[pid] = identity
            }
            guard identity.verified, let identifier = identity.identifier,
                  let kindByIdentity = promptKindsByIdentifier[identifier]
            else {
                continue
            }

            var kind: String? = kindByIdentity
            if kind == "security-agent" && title.lowercased().contains("keychain") {
                kind = "keychain"
            }
            if kind == "loginwindow" && layer < 0 {
                continue
            }

            guard let resolvedKind = kind else { continue }

            let windowButtons: [PromptButtonInfo]
            if includeButtons {
                let buttons: [PromptButtonInfo]
                if let cached = buttonCache[pid] {
                    buttons = cached
                } else {
                    let found = collectButtons(for: pid)
                    buttonCache[pid] = found
                    buttons = found
                }
                windowButtons = buttons.filter { btn in
                    btn.x >= x - 4 && btn.x <= x + width + 4 && btn.y >= y - 4 && btn.y <= y + height + 4
                }
            } else {
                windowButtons = []
            }

            prompts.append(
                DetectedPromptInfo(
                    kind: resolvedKind,
                    ownerName: owner,
                    windowTitle: title,
                    pid: pid,
                    bounds: RectInfo(x: x, y: y, width: width, height: height),
                    buttons: windowButtons,
                    requiresElevatedBackend: true
                )
            )
        }

        let hasAuthPrompt = prompts.contains { $0.kind == "security-agent" || $0.kind == "keychain" }
        if !hasAuthPrompt {
            // macOS 26/27 can host System Settings auth sheets via LocalAuthenticationRemoteService.xpc
            // as an NSRemoteView whose owner name truncates at 31 chars and is not marked onscreen.
            // Use .optionOnScreenOnly for reliable front-to-back dialog ordering and verify the
            // remote XPC PID with SecCode before trusting it.
            let onscreenWindows =
                (CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]])
                ?? windowList.filter { $0[kCGWindowIsOnscreen as String] as? Bool == true }

            let hostedRemoteRects: [RectInfo] = windowList.compactMap { win in
                let owner = win[kCGWindowOwnerName as String] as? String ?? ""
                let alpha = (win[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
                let rPid = pid_t(win[kCGWindowOwnerPID as String] as? Int32 ?? 0)
                guard rPid > 0,
                      owner.hasPrefix("LocalAuthenticationRemoteServic"),
                      alpha > 0,
                      let boundsDict = win[kCGWindowBounds as String] as? [String: Any],
                      let x = (boundsDict["X"] as? NSNumber)?.doubleValue,
                      let y = (boundsDict["Y"] as? NSNumber)?.doubleValue,
                      let width = (boundsDict["Width"] as? NSNumber)?.doubleValue,
                      let height = (boundsDict["Height"] as? NSNumber)?.doubleValue,
                      width >= 80, height >= 20,
                      !(x == 0 && width == 500 && height == 500)
                else {
                    return nil
                }
                let identity: (verified: Bool, identifier: String?)
                if let cached = verificationCache[rPid] {
                    identity = cached
                } else {
                    identity = verifyAppleSignedProcess(pid: rPid)
                    verificationCache[rPid] = identity
                }
                guard identity.verified && identity.identifier == "com.apple.LocalAuthenticationRemoteService" else {
                    return nil
                }
                return RectInfo(x: x, y: y, width: width, height: height)
            }

            if !hostedRemoteRects.isEmpty {
                let hostDialog = onscreenWindows.first { win in
                    let owner = win[kCGWindowOwnerName as String] as? String ?? ""
                    let layer = win[kCGWindowLayer as String] as? Int ?? 0
                    let alpha = (win[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
                    guard layer >= 0, layer < 20, alpha > 0, !chromeOwners.contains(owner),
                          let boundsDict = win[kCGWindowBounds as String] as? [String: Any],
                          let topX = (boundsDict["X"] as? NSNumber)?.doubleValue,
                          let topY = (boundsDict["Y"] as? NSNumber)?.doubleValue,
                          let topWidth = (boundsDict["Width"] as? NSNumber)?.doubleValue,
                          let topHeight = (boundsDict["Height"] as? NSNumber)?.doubleValue,
                          topWidth > 80, topHeight > 40,
                          topWidth <= 900, topHeight <= 800
                    else {
                        return false
                    }
                    return hostedRemoteRects.contains { r in
                        r.x >= topX - 4 && r.y >= topY - 4
                            && (r.x + r.width) <= (topX + topWidth + 4)
                            && (r.y + r.height) <= (topY + topHeight + 4)
                    }
                }

                if let top = hostDialog,
                   let topBounds = top[kCGWindowBounds as String] as? [String: Any],
                   let topX = (topBounds["X"] as? NSNumber)?.doubleValue,
                   let topY = (topBounds["Y"] as? NSNumber)?.doubleValue,
                   let topWidth = (topBounds["Width"] as? NSNumber)?.doubleValue,
                   let topHeight = (topBounds["Height"] as? NSNumber)?.doubleValue
                {
                    let topOwner = top[kCGWindowOwnerName as String] as? String ?? ""
                    let topTitle = top[kCGWindowName as String] as? String ?? ""
                    let topPid = pid_t(top[kCGWindowOwnerPID as String] as? Int32 ?? 0)
                    let windowButtons: [PromptButtonInfo]
                    if includeButtons {
                        let buttons: [PromptButtonInfo]
                        if let cached = buttonCache[topPid] {
                            buttons = cached
                        } else {
                            let found = collectButtons(for: topPid)
                            buttonCache[topPid] = found
                            buttons = found
                        }
                        windowButtons = buttons.filter { btn in
                            btn.x >= topX - 4 && btn.x <= topX + topWidth + 4
                                && btn.y >= topY - 4 && btn.y <= topY + topHeight + 4
                        }
                    } else {
                        windowButtons = []
                    }
                    prompts.append(
                        DetectedPromptInfo(
                            kind: "security-agent",
                            ownerName: "LocalAuthenticationRemoteService",
                            windowTitle: topTitle.isEmpty ? topOwner : topTitle,
                            pid: topPid,
                            bounds: RectInfo(x: topX, y: topY, width: topWidth, height: topHeight),
                            buttons: windowButtons,
                            requiresElevatedBackend: true
                        )
                    )
                }
            }
        }

        return PromptInspectionPayload(
            source: "t3nokvm-macos-helper",
            available: true,
            hasProtectedPrompt: !prompts.isEmpty,
            prompts: prompts,
            error: nil
        )
    }

    static func inspectFocus() -> FocusInspectionPayload {
        let frontmost = NSWorkspace.shared.frontmostApplication
        var appName = frontmost?.localizedName ?? frontmost?.executableURL?.lastPathComponent ?? ""
        var appPid: Int32 = frontmost?.processIdentifier ?? 0

        guard AXIsProcessTrusted() else {
            return FocusInspectionPayload(
                available: false,
                frontmostApp: appName,
                frontmostPid: appPid,
                focusedRole: "",
                isSecureTextField: false,
                ownedByProtectedAuth: false,
                verifiedCodeSignature: false,
                signingIdentifier: nil,
                error: "Accessibility permission (AXIsProcessTrusted) is not granted"
            )
        }

        let systemWide = AXUIElementCreateSystemWide()
        var focusedAppElement: AXUIElement?
        var focusedAppRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(systemWide, kAXFocusedApplicationAttribute as CFString, &focusedAppRef) == .success,
           let ref = focusedAppRef,
           CFGetTypeID(ref) == AXUIElementGetTypeID()
        {
            let axApp = unsafeBitCast(ref, to: AXUIElement.self)
            focusedAppElement = axApp
            var axPid: pid_t = 0
            if AXUIElementGetPid(axApp, &axPid) == .success, axPid > 0 {
                appPid = axPid
                if let running = NSRunningApplication(processIdentifier: axPid),
                   let localized = running.localizedName, !localized.isEmpty
                {
                    appName = localized
                }
            }
        }

        var focusedElRef: CFTypeRef?
        var elErr = AXUIElementCopyAttributeValue(systemWide, kAXFocusedUIElementAttribute as CFString, &focusedElRef)
        if elErr != .success, let axApp = focusedAppElement {
            elErr = AXUIElementCopyAttributeValue(axApp, kAXFocusedUIElementAttribute as CFString, &focusedElRef)
        }

        guard elErr == .success,
              let elRef = focusedElRef,
              CFGetTypeID(elRef) == AXUIElementGetTypeID()
        else {
            return FocusInspectionPayload(
                available: false,
                frontmostApp: appName,
                frontmostPid: appPid,
                focusedRole: "",
                isSecureTextField: false,
                ownedByProtectedAuth: false,
                verifiedCodeSignature: false,
                signingIdentifier: nil,
                error: "Unable to query kAXFocusedUIElementAttribute (AXError \(elErr.rawValue))"
            )
        }

        let focusedElement = unsafeBitCast(elRef, to: AXUIElement.self)
        var elPid: pid_t = 0
        if AXUIElementGetPid(focusedElement, &elPid) == .success, elPid > 0 {
            appPid = elPid
            if let running = NSRunningApplication(processIdentifier: elPid),
               let localized = running.localizedName, !localized.isEmpty
            {
                appName = localized
            }
        }

        var roleRef: CFTypeRef?
        let role = (AXUIElementCopyAttributeValue(focusedElement, kAXRoleAttribute as CFString, &roleRef) == .success)
            ? (roleRef as? String ?? "")
            : ""

        var subroleRef: CFTypeRef?
        let subrole = (AXUIElementCopyAttributeValue(focusedElement, kAXSubroleAttribute as CFString, &subroleRef) == .success)
            ? (subroleRef as? String ?? "")
            : ""

        let isSecureTextField =
            (role == "AXSecureTextField") ||
            (subrole == (kAXSecureTextFieldSubrole as String))

        let identity = verifyAppleSignedProcess(pid: appPid)
        let isAllowlisted = identity.verified && identity.identifier.map { protectedAuthIdentifiers.contains($0) } == true

        return FocusInspectionPayload(
            available: true,
            frontmostApp: appName,
            frontmostPid: appPid,
            focusedRole: subrole.isEmpty ? role : "\(role):\(subrole)",
            isSecureTextField: isSecureTextField,
            ownedByProtectedAuth: isAllowlisted,
            verifiedCodeSignature: identity.verified,
            signingIdentifier: identity.identifier,
            error: nil
        )
    }

    private static let maxVisitedNodes = 2000

    private static func collectButtons(for pid: pid_t) -> [PromptButtonInfo] {
        guard AXIsProcessTrusted() else { return [] }
        // Setting timeout on the system-wide element applies process-wide to child AX calls too.
        AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), 1.5)
        let app = AXUIElementCreateApplication(pid)
        var result: [PromptButtonInfo] = []
        var visited = 0
        walkAX(element: app, depth: 0, maxDepth: 8, visited: &visited, out: &result)
        return result
    }

    private static func walkAX(
        element: AXUIElement,
        depth: Int,
        maxDepth: Int,
        visited: inout Int,
        out: inout [PromptButtonInfo]
    ) {
        if depth > maxDepth || visited >= maxVisitedNodes { return }
        visited += 1

        var roleRef: CFTypeRef?
        let role = (AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleRef) == .success)
            ? (roleRef as? String ?? "")
            : ""

        if role == kAXButtonRole as String || role == kAXCheckBoxRole as String {
            var titleRef: CFTypeRef?
            var descRef: CFTypeRef?
            let title = (AXUIElementCopyAttributeValue(element, kAXTitleAttribute as CFString, &titleRef) == .success)
                ? (titleRef as? String ?? "")
                : ""
            let desc = (AXUIElementCopyAttributeValue(element, kAXDescriptionAttribute as CFString, &descRef) == .success)
                ? (descRef as? String ?? "")
                : ""
            let label = !title.isEmpty ? title : desc

            var posRef: CFTypeRef?
            var sizeRef: CFTypeRef?
            if !label.isEmpty,
               AXUIElementCopyAttributeValue(element, kAXPositionAttribute as CFString, &posRef) == .success,
               AXUIElementCopyAttributeValue(element, kAXSizeAttribute as CFString, &sizeRef) == .success,
               let posVal = posRef, let sizeVal = sizeRef,
               CFGetTypeID(posVal) == AXValueGetTypeID(),
               CFGetTypeID(sizeVal) == AXValueGetTypeID()
            {
                let posAX = unsafeBitCast(posVal, to: AXValue.self)
                let sizeAX = unsafeBitCast(sizeVal, to: AXValue.self)
                if AXValueGetType(posAX) == .cgPoint, AXValueGetType(sizeAX) == .cgSize {
                    var pt = CGPoint.zero
                    var sz = CGSize.zero
                    if AXValueGetValue(posAX, .cgPoint, &pt), AXValueGetValue(sizeAX, .cgSize, &sz) {
                        out.append(
                            PromptButtonInfo(
                                title: label,
                                x: pt.x + sz.width / 2.0,
                                y: pt.y + sz.height / 2.0,
                                width: sz.width,
                                height: sz.height
                            )
                        )
                    }
                }
            }
        }

        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement]
        {
            for child in children {
                if visited >= maxVisitedNodes { break }
                walkAX(element: child, depth: depth + 1, maxDepth: maxDepth, visited: &visited, out: &out)
            }
        }
    }
}
