import SwiftUI
import Capacitor
import LocalAuthentication
import Security
import AVFoundation
import PushKit
import CallKit
import UserNotifications
import AudioToolbox

public struct CapacitorView: UIViewControllerRepresentable {
    public func makeUIViewController(context: Context) -> CAPBridgeViewController {
        CipherBridgeViewController()
    }

    public func updateUIViewController(_ vc: CAPBridgeViewController, context: Context) {}
}

// Registriert die app-eigenen Erweiterungen bei der Capacitor-Brücke.
class CipherBridgeViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(CipherBioPlugin())
        bridge?.registerPluginInstance(CipherScanPlugin())
        bridge?.registerPluginInstance(CipherRingPlugin())
        bridge?.registerPluginInstance(CipherVoipPlugin())
        bridge?.registerPluginInstance(CipherLinkPlugin())
    }
}

// Universal Links: ein Tikho-Link (https://app.tikho.app/app/#…) öffnet die App statt Safari.
// Weitergegeben wird nur das #Fragment (Einladung oder Geräte-Verknüpfung); die Web-Seite holt es
// mit take() ab, beim Kaltstart beim Hochfahren, sonst nach dem Ereignis «tikholink».
@objc(CipherLinkPlugin)
public class CipherLinkPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CipherLinkPlugin"
    public let jsName = "CipherLink"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "take", returnType: CAPPluginReturnPromise),
    ]
    private var pending: String?

    static func fragment(_ url: URL?) -> String? {
        guard let url = url, url.scheme == "https", url.host?.lowercased() == "app.tikho.app",
              url.path == "/app" || url.path.hasPrefix("/app/"),
              let frag = url.fragment, !frag.isEmpty, frag.count < 400 else { return nil }
        return frag
    }

    override public func load() {
        pending = Self.fragment(SceneDelegateProxy.shared.lastURL)
        NotificationCenter.default.addObserver(forName: .capacitorOpenUniversalLink, object: nil, queue: .main) { [weak self] note in
            guard let self = self, let obj = note.object as? [String: Any],
                  let frag = Self.fragment(obj["url"] as? URL) else { return }
            self.pending = frag
            self.bridge?.triggerWindowJSEvent(eventName: "tikholink")
        }
    }

    @objc func take(_ call: CAPPluginCall) {
        DispatchQueue.main.async {
            let f = self.pending
            self.pending = nil
            call.resolve(f.map { ["frag": $0] } ?? [:])
        }
    }
}

// Face ID / Touch ID für den Tresor.
// Ein zufälliges 32-Byte-Geheimnis liegt im Schlüsselbund, geschützt mit .biometryCurrentSet:
// iOS gibt es nur nach erfolgreicher biometrischer Prüfung heraus (die Secure Enclave prüft),
// nur auf diesem Gerät (ThisDeviceOnly, nicht in Backups oder iCloud) und nie mehr, sobald
// jemand ein Gesicht oder einen Finger neu registriert. Mit dem Geheimnis verpackt die App den
// Tresorschlüssel; ohne Face ID bleibt nur die Passphrase.
@objc(CipherBioPlugin)
public class CipherBioPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CipherBioPlugin"
    public let jsName = "CipherBio"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "status", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "create", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "get", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "remove", returnType: CAPPluginReturnPromise),
    ]

    private let service = "app.tikho.ios.vault"
    private let account = "vault-bio-v1"

    private func biometryName(_ ctx: LAContext) -> String {
        switch ctx.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return ""
        }
    }

    @objc func status(_ call: CAPPluginCall) {
        let ctx = LAContext()
        var err: NSError?
        let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        call.resolve(["available": ok, "name": biometryName(ctx)])
    }

    @objc func create(_ call: CAPPluginCall) {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        // Erst prüfen, ob Face ID wirklich funktioniert, bevor etwas gespeichert wird.
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Turn on unlocking Tikho with Face ID") { ok, _ in
            guard ok else { return call.reject("cancelled") }
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return call.reject("random") }
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil) else {
                return call.reject("access")
            }
            self.deleteItem()
            let data = Data(bytes)
            let add: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: self.service,
                kSecAttrAccount as String: self.account,
                kSecAttrAccessControl as String: access,
                kSecUseDataProtectionKeychain as String: true,
                kSecValueData as String: data,
            ]
            let st = SecItemAdd(add as CFDictionary, nil)
            for i in 0..<bytes.count { bytes[i] = 0 }
            guard st == errSecSuccess else { return call.reject("keychain \(st)") }
            call.resolve(["secret": data.base64EncodedString()])
        }
    }

    @objc func get(_ call: CAPPluginCall) {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        ctx.touchIDAuthenticationAllowableReuseDuration = 0
        // Zwei Sperren: zuerst ausdrücklich Face ID verlangen, dann den Eintrag mit genau dieser
        // geprüften Sitzung lesen (dessen eigene Zugriffsregel erzwingt die Secure Enclave).
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock Tikho") { ok, _ in
            guard ok else { return call.reject("denied") }
            self.readItem(ctx, call)
        }
    }

    private func readItem(_ ctx: LAContext, _ call: CAPPluginCall) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: ctx,
        ]
        DispatchQueue.global(qos: .userInitiated).async {
            var out: CFTypeRef?
            let st = SecItemCopyMatching(q as CFDictionary, &out)
            guard st == errSecSuccess, let data = out as? Data, data.count == 32 else {
                // errSecItemNotFound: nach neuer Face-ID-Registrierung ungültig geworden
                return call.reject(st == errSecItemNotFound ? "gone" : "denied")
            }
            call.resolve(["secret": data.base64EncodedString()])
        }
    }

    @objc func remove(_ call: CAPPluginCall) {
        let st = deleteItem()
        // Nur beim Notfall-Löschen: keine Meldungen und keine klingelnden Anrufe mehr für den gelöschten Tresor.
        // Face ID ausschalten entfernt nur den Schlüssel.
        if call.getBool("erase") ?? false {
            UserDefaults.standard.set(true, forKey: "tikho.erased")
            DispatchQueue.main.async { UIApplication.shared.unregisterForRemoteNotifications() }
            CipherVoip.shared.stopVoip()
        }
        if st == errSecSuccess || st == errSecItemNotFound { call.resolve() } else { call.reject("keychain " + String(st)) }
    }

    @discardableResult
    private func deleteItem() -> OSStatus {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        return SecItemDelete(q as CFDictionary)
    }
}


// QR-Scanner mit der iOS-Kamera (nur QR-Codes). Das Bild bleibt im Gerät; zurück geht nur der Text des Codes.
@objc(CipherScanPlugin)
public class CipherScanPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CipherScanPlugin"
    public let jsName = "CipherScan"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "scan", returnType: CAPPluginReturnPromise),
    ]

    @objc func scan(_ call: CAPPluginCall) {
        let start = {
            DispatchQueue.main.async {
                guard let host = self.bridge?.viewController else { return call.reject("unavailable") }
                let vc = QRScanController()
                vc.done = { text in
                    if let text = text { call.resolve(["text": text]) } else { call.reject("cancelled") }
                }
                vc.modalPresentationStyle = .fullScreen
                host.present(vc, animated: true)
            }
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: start()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { ok in ok ? start() : call.reject("denied") }
        default: call.reject("denied")
        }
    }
}

final class QRScanController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var done: ((String?) -> Void)?
    private let session = AVCaptureSession()
    private var finished = false
    private var pendingMessage: String?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let cam = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: cam), session.canAddInput(input) else {
            showMessage("No camera available.")
            return
        }
        session.addInput(input)
        let out = AVCaptureMetadataOutput()
        guard session.canAddOutput(out) else { return showMessage("No camera available.") }
        session.addOutput(out)
        out.setMetadataObjectsDelegate(self, queue: .main)
        out.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        addOverlay()
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        view.layer.sublayers?.compactMap { $0 as? AVCaptureVideoPreviewLayer }.forEach { $0.frame = view.bounds }
    }

    private func addOverlay() {
        let frame = UIView()
        frame.translatesAutoresizingMaskIntoConstraints = false
        frame.layer.borderColor = UIColor.white.cgColor
        frame.layer.borderWidth = 3
        frame.layer.cornerRadius = 28
        view.addSubview(frame)
        let label = UILabel()
        label.translatesAutoresizingMaskIntoConstraints = false
        label.text = "Scan the Tikho code of the person you want to chat with"
        label.textColor = .white
        label.font = .systemFont(ofSize: 17, weight: .semibold)
        label.numberOfLines = 0
        label.textAlignment = .center
        view.addSubview(label)
        var conf = UIButton.Configuration.filled()
        conf.title = "Cancel"
        conf.baseBackgroundColor = UIColor(white: 0.15, alpha: 0.85)
        conf.baseForegroundColor = .white
        conf.cornerStyle = .capsule
        conf.contentInsets = NSDirectionalEdgeInsets(top: 14, leading: 32, bottom: 14, trailing: 32)
        let cancel = UIButton(configuration: conf, primaryAction: UIAction { [weak self] _ in self?.finish(nil) })
        cancel.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(cancel)
        NSLayoutConstraint.activate([
            frame.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            frame.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -20),
            frame.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.68),
            frame.heightAnchor.constraint(equalTo: frame.widthAnchor),
            label.bottomAnchor.constraint(equalTo: frame.topAnchor, constant: -28),
            label.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            label.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),
            cancel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            cancel.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24),
        ])
    }

    private func showMessage(_ text: String) { pendingMessage = text }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard let text = pendingMessage else { return }
        pendingMessage = nil
        let a = UIAlertController(title: text, message: nil, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "OK", style: .default) { [weak self] _ in self?.finish(nil) })
        present(a, animated: true)
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !finished, let code = objects.compactMap({ $0 as? AVMetadataMachineReadableCodeObject }).first?.stringValue else { return }
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        finish(code)
    }

    private func finish(_ text: String?) {
        guard !finished else { return }
        finished = true
        let s = session
        DispatchQueue.global(qos: .userInitiated).async { s.stopRunning() }
        dismiss(animated: true) { self.done?(text) }
    }
}


// Klingeln bei eingehenden Anrufen, solange die App offen ist: Klingelton (hält sich an den
// Lautlos-Schalter, wie normale Anrufe) und Vibration alle 1,5 s. Stoppt spätestens nach 60 s.
@objc(CipherRingPlugin)
public class CipherRingPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CipherRingPlugin"
    public let jsName = "CipherRing"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "start", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "stop", returnType: CAPPluginReturnPromise),
    ]
    private var engine: AVAudioEngine?
    private var buzz: Timer?
    private var guardTimer: Timer?

    @objc func start(_ call: CAPPluginCall) {
        DispatchQueue.main.async {
            self.halt()
            self.playTone()
            AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)
            self.buzz = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { _ in AudioServicesPlaySystemSound(kSystemSoundID_Vibrate) }
            // Das Plugin lebt so lange wie die App; die starke Bindung ist hier gewollt (wie im umgebenden Block).
            self.guardTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: false) { _ in self.halt() }
            call.resolve()
        }
    }

    @objc func stop(_ call: CAPPluginCall) {
        DispatchQueue.main.async { self.halt(); call.resolve() }
    }

    private func halt() {
        buzz?.invalidate(); buzz = nil
        guardTimer?.invalidate(); guardTimer = nil
        if let e = engine { e.stop(); engine = nil
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation) }
    }

    // Zweiklang (E5, H5) mit weichem Ausklingen, zweimal, dann Pause; 3 s, endlos wiederholt.
    private func playTone() {
        let rate = 44100.0
        guard let fmt = AVAudioFormat(standardFormatWithSampleRate: rate, channels: 1),
              let buf = AVAudioPCMBuffer(pcmFormat: fmt, frameCapacity: AVAudioFrameCount(rate * 3)) else { return }
        buf.frameLength = buf.frameCapacity
        let d = buf.floatChannelData![0]
        let notes: [(Double, Double)] = [(0.0, 659.25), (0.18, 987.77), (0.6, 659.25), (0.78, 987.77)]
        for i in 0..<Int(buf.frameLength) {
            let t = Double(i) / rate
            var v = 0.0
            for (start, f) in notes where t >= start {
                let x = t - start
                if x > 1.2 { continue }
                let env = min(1, x / 0.005) * exp(-x * 4.5)
                v += env * (sin(2 * .pi * f * x) + 0.25 * sin(4 * .pi * f * x))
            }
            d[i] = Float(v * 0.28)
        }
        do {
            try AVAudioSession.sharedInstance().setCategory(.soloAmbient)
            try AVAudioSession.sharedInstance().setActive(true)
            let e = AVAudioEngine()
            let node = AVAudioPlayerNode()
            e.attach(node)
            e.connect(node, to: e.mainMixerNode, format: fmt)
            try e.start()
            node.scheduleBuffer(buf, at: nil, options: .loops)
            node.play()
            engine = e
        } catch { engine = nil }
    }
}


// Anrufe bei geschlossener App: Apple weckt Tikho mit einem VoIP-Push ohne Inhalt, die App
// meldet sofort einen eingehenden Anruf an CallKit (iOS-Anrufanzeige, auch im Sperrbildschirm).
// Wer anruft, weiss die App in diesem Moment nicht: der Push trägt keinen Namen und keinen Chat.
// Angezeigt wird darum nur «Tikho». Nimmt man an, öffnet man Tikho, entsperrt, der Chat
// verbindet sich, der Anrufer klingelt direkt durch und der Anruf wird automatisch angenommen.
final class CipherVoip: NSObject, PKPushRegistryDelegate, CXProviderDelegate {
    static let shared = CipherVoip()
    private var registry: PKPushRegistry?
    private let provider: CXProvider
    private let controller = CXCallController()
    private(set) var token: String?
    private var waiting: [CAPPluginCall] = []
    private var current: UUID?
    private var currentTag: String? // zufällige Kennung des Anrufs aus dem Weck-Push («w»)
    private var answeredAt: Date?
    private var timeout: Timer?

    private override init() {
        let cfg = CXProviderConfiguration()
        cfg.supportsVideo = true
        cfg.maximumCallsPerCallGroup = 1
        cfg.maximumCallGroups = 1
        cfg.supportedHandleTypes = [.generic]
        cfg.includesCallsInRecents = false // keine Spur in der Anrufliste des iPhones
        if let img = UIImage(named: "CallIcon") { cfg.iconTemplateImageData = img.pngData() }
        provider = CXProvider(configuration: cfg)
        super.init()
        provider.setDelegate(self, queue: nil)
    }

    func start() {
        let r = PKPushRegistry(queue: .main)
        r.delegate = self
        registry = r
        // Nach dem Notfall-Löschen nicht für Weckrufe anmelden: Apple stellt dann keine VoIP-Pushes mehr zu,
        // und das iPhone zeigt keine kurze Anrufanzeige mehr, bis ein neuer Tresor sich anmeldet (waitToken).
        if !UserDefaults.standard.bool(forKey: "tikho.erased") { r.desiredPushTypes = [.voIP] }
    }
    func stopVoip() {
        DispatchQueue.main.async { self.registry?.desiredPushTypes = []; self.token = nil }
    }

    // MARK: Token
    func pushRegistry(_ registry: PKPushRegistry, didUpdate credentials: PKPushCredentials, for type: PKPushType) {
        token = credentials.token.map { String(format: "%02x", $0) }.joined()
        let w = waiting; waiting = []
        for c in w { resolveToken(c) }
    }
    func pushRegistry(_ registry: PKPushRegistry, didInvalidatePushTokenFor type: PKPushType) { token = nil }

    func resolveToken(_ call: CAPPluginCall) {
        #if DEBUG
        let dev = true
        #else
        let dev = false
        #endif
        call.resolve(["token": token ?? NSNull(), "dev": dev, "b": Bundle.main.bundleIdentifier ?? ""])
    }
    func waitToken(_ call: CAPPluginCall) {
        // Ein neuer Tresor meldet sich für Anrufe an: ab jetzt wieder klingeln lassen.
        UserDefaults.standard.removeObject(forKey: "tikho.erased")
        if let r = registry, r.desiredPushTypes?.isEmpty ?? true { DispatchQueue.main.async { r.desiredPushTypes = [.voIP] } }
        if token != nil { return resolveToken(call) }
        waiting.append(call)
        DispatchQueue.main.asyncAfter(deadline: .now() + 20) { [weak self] in
            guard let self = self, let i = self.waiting.firstIndex(where: { $0 === call }) else { return }
            self.waiting.remove(at: i)
            self.resolveToken(call)
        }
    }

    // MARK: Meldungen für neue Nachrichten (ohne Inhalt: der Server schickt nur «New message»)
    private(set) var alertToken: String?
    private var alertWaiting: [CAPPluginCall] = []
    func requestAlerts(_ call: CAPPluginCall) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            DispatchQueue.main.async {
                guard granted else { return call.resolve(["token": NSNull(), "granted": false]) }
                if let t = self.alertToken { return call.resolve(["token": t, "granted": true]) }
                self.alertWaiting.append(call)
                UIApplication.shared.registerForRemoteNotifications()
                // CipherVoip.shared lebt so lange wie die App; die starke Bindung ist hier gewollt.
                DispatchQueue.main.asyncAfter(deadline: .now() + 20) {
                    guard let i = self.alertWaiting.firstIndex(where: { $0 === call }) else { return }
                    self.alertWaiting.remove(at: i)
                    call.resolve(["token": NSNull(), "granted": true])
                }
            }
        }
    }
    func gotAlertToken(_ data: Data?) {
        if let d = data { alertToken = d.map { String(format: "%02x", $0) }.joined() }
        let w = alertWaiting; alertWaiting = []
        for c in w { c.resolve(["token": alertToken ?? NSNull(), "granted": true]) }
    }
    func clearBadge() { UNUserNotificationCenter.current().setBadgeCount(0) { _ in } }

    // MARK: Eingehender Weckruf
    func pushRegistry(_ registry: PKPushRegistry, didReceiveIncomingPushWith payload: PKPushPayload, for type: PKPushType, completion: @escaping () -> Void) {
        // iOS verlangt: jeder VoIP-Push meldet sofort einen Anruf an CallKit.
        let id = UUID()
        let up = CXCallUpdate()
        up.remoteHandle = CXHandle(type: .generic, value: "Tikho")
        up.localizedCallerName = "Tikho"
        up.hasVideo = false
        up.supportsHolding = false
        up.supportsGrouping = false
        up.supportsUngrouping = false
        up.supportsDTMF = false
        // Nach dem Notfall-Löschen: nur die von iOS verlangte Meldung, sofort beendet, kein Klingeln.
        let cancel = payload.dictionaryPayload["x"] != nil || UserDefaults.standard.bool(forKey: "tikho.erased")
        let busy = current != nil || cancel
        provider.reportNewIncomingCall(with: id, update: up) { [weak self] err in
            guard let self = self else { return completion() }
            if cancel {
                // Anrufer hat aufgelegt: iOS verlangt trotzdem eine Meldung; sie wird sofort beendet,
                // zusammen mit der noch klingelnden Anzeige.
                if err == nil { self.provider.reportCall(with: id, endedAt: nil, reason: .remoteEnded) }
                // Nur den Anruf mit derselben Kennung beenden; ein Abbruch ohne passende Kennung lässt andere Anrufe unberührt.
                let xw = payload.dictionaryPayload["w"] as? String
                if let c = self.current, self.answeredAt == nil, let t = self.currentTag, t == xw {
                    self.provider.reportCall(with: c, endedAt: nil, reason: .remoteEnded)
                    self.current = nil
                    self.currentTag = nil
                    self.timeout?.invalidate()
                }
                return completion()
            }
            if err != nil || busy {
                // Schon ein Anruf da (oder abgelehnt, z. B. Fokus): diesen gleich wieder beenden.
                if err == nil { self.provider.reportCall(with: id, endedAt: nil, reason: .unanswered) }
                return completion()
            }
            self.current = id
            if let w = payload.dictionaryPayload["w"] as? String, w.count == 32, w.allSatisfy({ $0.isHexDigit }) { self.currentTag = w } else { self.currentTag = nil }
            self.answeredAt = nil
            self.timeout?.invalidate()
            // Kein Inhalt im Push, also auch kein «Aufgelegt»-Signal: nach 60 s als verpasst beenden.
            self.timeout = Timer.scheduledTimer(withTimeInterval: 60, repeats: false) { [weak self] _ in
                guard let self = self, let c = self.current, self.answeredAt == nil else { return }
                self.provider.reportCall(with: c, endedAt: nil, reason: .unanswered)
                self.current = nil
            }
            completion()
        }
    }

    // MARK: Übergabe an den Chat
    // Der Chat meldet einen eingehenden Anruf. Wurde in der Anrufanzeige angenommen (in den
    // letzten 30 s), übernimmt der Chat. Die CallKit-Anzeige wird in jedem Fall beendet,
    // damit nicht zweimal geklingelt wird.
    func claim(_ w: String?) -> Bool {
        // Trägt der Weckruf eine Anruf-Kennung, gehört die Anzeige nur zum Chat mit derselben Kennung.
        // Ein anderer klingelnder Chat bekommt sie nicht und lässt sie unberührt.
        // Fehlt die Kennung auf einer Seite, wird nichts übernommen (der Chat klingelt dann selbst).
        if current != nil, currentTag == nil || currentTag != w { return false }
        // Kurzes Fenster: die Annahme gilt nur einmal und höchstens 30 s.
        let answered = answeredAt.map { Date().timeIntervalSince($0) < 30 } ?? false
        answeredAt = nil
        currentTag = nil
        timeout?.invalidate()
        if let c = current {
            current = nil
            if answered { controller.request(CXTransaction(action: CXEndCallAction(call: c))) { _ in } }
            else { provider.reportCall(with: c, endedAt: nil, reason: .answeredElsewhere) }
        }
        return answered
    }

    // MARK: CXProviderDelegate
    func providerDidReset(_ provider: CXProvider) { current = nil; currentTag = nil; answeredAt = nil }
    func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        answeredAt = Date()
        timeout?.invalidate()
        action.fulfill()
        // Übernimmt kein Chat den angenommenen Anruf (der Anrufer hat schon aufgelegt), die Anzeige
        // nach 45 s selbst beenden, statt sie endlos stehen zu lassen.
        let id = action.callUUID
        timeout = Timer.scheduledTimer(withTimeInterval: 45, repeats: false) { [weak self] _ in
            guard let self = self, self.current == id else { return }
            self.controller.request(CXTransaction(action: CXEndCallAction(call: id))) { _ in }
        }
    }
    func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        if action.callUUID == current { current = nil; currentTag = nil; answeredAt = nil }
        action.fulfill()
    }
}

@objc(CipherVoipPlugin)
public class CipherVoipPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CipherVoipPlugin"
    public let jsName = "CipherVoip"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "token", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "claim", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "alerts", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearBadge", returnType: CAPPluginReturnPromise),
    ]
    @objc func token(_ call: CAPPluginCall) { DispatchQueue.main.async { CipherVoip.shared.waitToken(call) } }
    @objc func claim(_ call: CAPPluginCall) { let w = call.getString("w"); DispatchQueue.main.async { call.resolve(["answered": CipherVoip.shared.claim(w)]) } }
    @objc func alerts(_ call: CAPPluginCall) { DispatchQueue.main.async { CipherVoip.shared.requestAlerts(call) } }
    @objc func clearBadge(_ call: CAPPluginCall) { DispatchQueue.main.async { CipherVoip.shared.clearBadge(); call.resolve() } }
}
