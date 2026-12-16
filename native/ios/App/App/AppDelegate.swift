import UIKit
import Capacitor

class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        CipherVoip.shared.start() // früh: ein VoIP-Push kann die App im Hintergrund starten
        // Den Web-Speicher (Tresor in IndexedDB) aus iCloud- und Computer-Backups heraushalten: Sonst läge der
        // Tresor dort, nur durch die Passphrase geschützt, und das Notfall-Löschen erreichte die Sicherung nicht.
        excludeWebDataFromBackup()
        return true
    }

    private func excludeWebDataFromBackup() {
        let fm = FileManager.default
        guard let lib = fm.urls(for: .libraryDirectory, in: .userDomainMask).first else { return }
        for name in ["WebKit", "Caches", "Cookies"] {
            var url = lib.appendingPathComponent(name, isDirectory: true)
            if !fm.fileExists(atPath: url.path) { try? fm.createDirectory(at: url, withIntermediateDirectories: true) }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        }
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: connectingSceneSession.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        CipherVoip.shared.gotAlertToken(deviceToken)
    }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        CipherVoip.shared.gotAlertToken(nil)
    }

    func application(
        _ application: UIApplication,
        supportedInterfaceOrientationsFor window: UIWindow?
    ) -> UIInterfaceOrientationMask {
        ApplicationDelegateProxy.shared.application(application, supportedInterfaceOrientationsFor: window)
    }
}
