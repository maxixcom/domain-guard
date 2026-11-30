import AppKit
import SwiftUI

@main
struct DomainGuardApp: App {
    @NSApplicationDelegateAdaptor private var lifecycle: DomainGuardLifecycle

    var body: some Scene {
        Window("DomainGuard", id: "settings") {
            SettingsView(model: lifecycle.model)
                .frame(minWidth: 700, minHeight: 570)
                .background(SettingsWindowObserver())
        }
        .defaultSize(width: 860, height: 680)

        MenuBarExtra {
            StatusMenu(model: lifecycle.model, uninstall: lifecycle.uninstall)
        } label: {
            MenuBarIcon(model: lifecycle.model)
        }
    }
}

@MainActor
private final class DomainGuardLifecycle: NSObject, NSApplicationDelegate {
    let model = ProfilesModel()
    private var uninstalling = false
    private var readyToExit = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        if CommandLine.arguments.contains("--uninstall") { uninstall() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if readyToExit { return .terminateNow }
        if uninstalling { return .terminateCancel }
        guard !model.busy else { return .terminateCancel }
        Task {
            let stopped = await model.prepareToQuit()
            sender.reply(toApplicationShouldTerminate: stopped)
            if !stopped {
                let alert = NSAlert()
                alert.alertStyle = .warning
                alert.messageText = "DomainGuard продолжает работать"
                alert.informativeText = "Не удалось отключить активный профиль. " + model.message
                alert.addButton(withTitle: "OK")
                if let window = sender.keyWindow {
                    alert.beginSheetModal(for: window, completionHandler: nil)
                } else {
                    sender.activate()
                    alert.runModal()
                }
            }
        }
        return .terminateLater
    }

    func uninstall() {
        guard !uninstalling, !model.busy else { return }
        let app = Bundle.main.bundleURL.standardizedFileURL
        guard app.path == "/Applications/DomainGuard.app" else {
            showUninstallMessage("Откройте установленный DomainGuard", "Удаление запускается из /Applications/DomainGuard.app.")
            return
        }
        uninstalling = true
        Task {
            defer { uninstalling = false }
            let alert = NSAlert()
            alert.messageText = "Удалить DomainGuard?"
            alert.informativeText = "Сетевой фильтр и системное расширение будут отключены, а приложение перемещено в Корзину. Сохранённые профили и журнал останутся на Mac."
            alert.alertStyle = .warning
            alert.addButton(withTitle: "Отмена")
            alert.addButton(withTitle: "Удалить")
            NSApp.activate()
            guard alert.runModal() == .alertSecondButtonReturn else { return }
            guard let restart = await model.prepareToUninstall() else {
                showUninstallMessage("Удаление не завершено", model.message)
                return
            }
            do {
                try FileManager.default.trashItem(at: app, resultingItemURL: nil)
            } catch {
                showUninstallMessage("Фильтр отключён", "Переместите DomainGuard.app в Корзину через Finder. \(error.localizedDescription)")
                NSWorkspace.shared.activateFileViewerSelecting([app])
                return
            }
            if restart {
                showUninstallMessage("DomainGuard удалён", "macOS завершит удаление расширения при следующей перезагрузке.")
            }
            readyToExit = true
            NSApp.terminate(nil)
        }
    }

    private func showUninstallMessage(_ title: String, _ detail: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = detail
        alert.addButton(withTitle: "OK")
        NSApp.activate()
        alert.runModal()
    }
}

private struct SettingsWindowObserver: NSViewRepresentable {
    func makeNSView(context: Context) -> ObserverView { ObserverView() }
    func updateNSView(_ nsView: ObserverView, context: Context) {}

    final class ObserverView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self)
            guard let window else { return }
            center.addObserver(self, selector: #selector(showDockIcon), name: NSWindow.didBecomeKeyNotification, object: window)
            center.addObserver(self, selector: #selector(hideDockIcon), name: NSWindow.willCloseNotification, object: window)
            if window.isVisible { showDockIcon() }
        }

        @objc private func showDockIcon() { NSApp.setActivationPolicy(.regular) }
        @objc private func hideDockIcon() { NSApp.setActivationPolicy(.accessory) }
    }
}

private struct MenuBarIcon: View {
    @ObservedObject var model: ProfilesModel

    var body: some View {
        Label {
            Text("DomainGuard")
        } icon: {
            Image(nsImage: model.status?.profile == nil ? Self.idle : Self.active)
        }
    }

    private static let idle = icon("shield")
    private static let active = icon("checkmark.shield.fill")

    private static func icon(_ name: String) -> NSImage {
        let configuration = NSImage.SymbolConfiguration(pointSize: 18, weight: .semibold)
        let symbol = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(configuration)
        let size = NSSize(width: 20, height: 20)
        let image = NSImage(size: size, flipped: false) { _ in
            guard let symbol else { return false }
            let width = symbol.size.width
            let height = symbol.size.height
            symbol.draw(in: NSRect(x: (size.width - width) / 2, y: (size.height - height) / 2, width: width, height: height))
            return true
        }
        image.isTemplate = true
        return image
    }
}

private struct StatusMenu: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: ProfilesModel
    let uninstall: () -> Void

    var body: some View {
        Text(model.status?.profile?.name ?? "Нет активного профиля")
        if let check = model.lastFilterCheck {
            Text([check.profile, check.country, check.message].compactMap { $0 }.joined(separator: " · "))
        }
        if !model.message.isEmpty {
            Text(model.message)
        }
        Divider()
        ForEach(model.catalog.profiles) { profile in
            Button {
                Task { await model.apply(profile.id) }
            } label: {
                if model.status?.profile?.id == profile.id {
                    Label(profile.name, systemImage: "checkmark")
                } else {
                    Text(profile.name)
                }
            }
            .disabled(model.busy)
        }
        Button("Отключить все профили") { Task { await model.clearProfile() } }
            .disabled(model.busy || !model.enabled)
        Divider()
        Button("Открыть DomainGuard") {
            NSApp.setActivationPolicy(.regular)
            openWindow(id: "settings")
            NSApp.activate()
        }
        Button("Выйти из DomainGuard") { NSApp.terminate(nil) }
            .disabled(model.busy)
        Button("Удалить DomainGuard…", action: uninstall)
            .disabled(model.busy)
    }
}

private enum Section: String, CaseIterable, Identifiable {
    case profiles = "Профили"
    case applications = "Приложения"
    case history = "Журнал"
    var id: Self { self }

    var icon: String {
        switch self {
        case .profiles: "shield"
        case .applications: "square.grid.2x2"
        case .history: "clock"
        }
    }
}

private struct SettingsView: View {
    @ObservedObject var model: ProfilesModel
    @State private var section: Section? = .profiles
    @State private var profileDraft: ProfileEntry
    @State private var applicationDraft: Application
    @State private var applicationDomains: String

    init(model: ProfilesModel) {
        self.model = model
        let application = model.catalog.applications.first ?? Application()
        _profileDraft = State(initialValue: model.catalog.profiles.first ?? ProfileEntry())
        _applicationDraft = State(initialValue: application)
        _applicationDomains = State(initialValue: application.domains.joined(separator: "\n"))
    }

    var body: some View {
        NavigationSplitView {
            List(Section.allCases, selection: $section) { item in
                Label(item.rawValue, systemImage: item.icon).tag(item)
            }
            .navigationSplitViewColumnWidth(min: 155, ideal: 170)
            .safeAreaInset(edge: .bottom) {
                Label(model.status?.profile?.name ?? "Нет активного профиля",
                      systemImage: model.status?.profile == nil ? "shield" : "shield.lefthalf.filled")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
        } detail: {
            VStack(spacing: 0) {
                switch section ?? .profiles {
                case .profiles: ProfileEditor(model: model, draft: $profileDraft)
                case .applications: ApplicationsEditor(model: model, draft: $applicationDraft, domains: $applicationDomains)
                case .history: HistoryView(model: model)
                }
                if model.busy || !model.message.isEmpty {
                    Divider()
                    HStack {
                        if model.busy { ProgressView().controlSize(.small) }
                        Text(model.message.isEmpty ? "Подождите…" : model.message)
                        Spacer()
                    }
                    .font(.callout)
                    .padding(12)
                }
            }
            .navigationTitle((section ?? .profiles).rawValue)
        }
        .onChange(of: model.catalog.applications.map(\.id)) { _, ids in
            profileDraft.applicationIDs.removeAll { !ids.contains($0) }
        }
    }
}

private struct ProfileEditor: View {
    @ObservedObject var model: ProfilesModel
    @Binding var draft: ProfileEntry
    @State private var addingCountries = false
    @State private var confirmingDeletion = false

    private var selected: ProfileEntry? { model.catalog.profiles.first { $0.id == draft.id } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Picker("Профиль", selection: Binding(get: { draft.id }, set: select)) {
                    if selected == nil { Text("Новый профиль").tag(draft.id) }
                    ForEach(model.catalog.profiles) { Text($0.name).tag($0.id) }
                }
                Button("Новый профиль", systemImage: "plus") {
                    draft = ProfileEntry()
                }
                .labelStyle(.iconOnly)
                .help("Новый профиль")
                Button("Дублировать профиль", systemImage: "plus.square.on.square") {
                    if let copy = model.duplicate(draft) { draft = copy }
                }
                .labelStyle(.iconOnly)
                .help("Дублировать профиль")
                .disabled(selected == nil)
                Button("Удалить профиль", systemImage: "trash", role: .destructive) {
                    confirmingDeletion = true
                }
                .disabled(selected == nil)
            }
            Form {
                TextField("Название", text: $draft.name)
                SwiftUI.Section("Приложения") {
                    if model.catalog.applications.isEmpty {
                        Text("Сначала добавьте приложение во вкладке «Приложения».")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.catalog.applications) { application in
                        Toggle(application.name, isOn: Binding(
                            get: { draft.applicationIDs.contains(application.id) },
                            set: { enabled in
                                if enabled { draft.applicationIDs.append(application.id) }
                                else { draft.applicationIDs.removeAll { $0 == application.id } }
                            }
                        ))
                    }
                }
                SwiftUI.Section("Разрешённые страны выхода") {
                    ForEach(draft.countries.sorted(), id: \.self) { code in
                        HStack {
                            Text(countryLabel(code))
                            Spacer()
                            Button("Убрать страну", systemImage: "minus.circle") {
                                draft.countries.removeAll { $0 == code }
                            }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .help("Убрать страну")
                        }
                    }
                    Button("Выбрать страны", systemImage: "plus") { addingCountries = true }
                        .sheet(isPresented: $addingCountries) {
                            CountriesPicker(model: model, codes: $draft.countries)
                        }
                }
            }
            .formStyle(.grouped)
            HStack {
                Button("Сохранить") { if let saved = model.saveProfile(draft) { draft = saved } }
                Button("Применить профиль") {
                    guard let saved = model.saveProfile(draft) else { return }
                    draft = saved
                    Task { await model.apply(saved.id) }
                }
                .buttonStyle(.borderedProminent)
                Spacer()
                if model.enabled {
                    Button("Отключить все профили") { Task { await model.clearProfile() } }
                    Menu {
                        Button("Выключить системный фильтр") { Task { await model.disable() } }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .fixedSize()
                    .accessibilityLabel("Управление системным фильтром")
                }
            }
            FilterSummary(model: model)
        }
        .padding(16)
        .disabled(model.busy)
        .alert("Удалить профиль?", isPresented: $confirmingDeletion, presenting: selected) { profile in
            Button("Удалить", role: .destructive) {
                Task {
                    if await model.deleteProfile(profile.id), draft.id == profile.id {
                        draft = model.catalog.profiles.first ?? ProfileEntry()
                    }
                }
            }
        } message: { profile in
            Text("Профиль «\(profile.name)» будет удалён. Если он активен, DomainGuard сначала его отключит.")
        }
    }

    private func select(_ id: UUID) {
        if let profile = model.catalog.profiles.first(where: { $0.id == id }) { draft = profile }
    }
}

private struct CountriesPicker: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: ProfilesModel
    @Binding var codes: [String]
    @State private var query = ""
    @State private var custom = ""
    @State private var invalid = false

    private var visibleCountries: [String] {
        model.catalog.countries
            .filter { query.isEmpty || countryLabel($0).localizedStandardContains(query) }
            .map { (code: $0, name: countryName($0)) }
            .sorted {
                let order = $0.name.compare($1.name, options: .caseInsensitive, locale: countryLocale)
                return order == .orderedSame ? $0.code < $1.code : order == .orderedAscending
            }
            .map(\.code)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Разрешённые страны").font(.headline)
            TextField("Поиск по названию или коду", text: $query)
                .textFieldStyle(.roundedBorder)
            List {
                ForEach(visibleCountries, id: \.self) { code in
                    Toggle(countryLabel(code), isOn: Binding(
                        get: { codes.contains(code) },
                        set: { enabled in
                            if enabled { codes.append(code) }
                            else { codes.removeAll { $0 == code } }
                        }
                    ))
                }
            }
            HStack {
                TextField("Добавить код страны", text: $custom)
                Button("Добавить") {
                    guard let added = model.addCountry(custom) else { invalid = true; return }
                    if !codes.contains(added) { codes.append(added) }
                    custom = ""
                    invalid = false
                }
                .disabled(custom.isEmpty)
            }
            if invalid { Text("Введите допустимый двухбуквенный код.").foregroundStyle(.red) }
            Button("Готово") { dismiss() }
                .keyboardShortcut(.defaultAction)
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(16)
        .frame(width: 460, height: 500)
    }
}

private let countryLocale = Locale(identifier: "ru")

private func countryName(_ code: String) -> String {
    countryLocale.localizedString(forRegionCode: code) ?? code
}

private func countryLabel(_ code: String) -> String {
    let title = countryName(code)
    return [CountryCode.flag(code), title == code ? "" : title, code].filter { !$0.isEmpty }.joined(separator: " ")
}

private struct ApplicationsEditor: View {
    @ObservedObject var model: ProfilesModel
    @Binding var draft: Application
    @Binding var domains: String
    @State private var confirmingDeletion = false

    private var selected: Application? { model.catalog.applications.first { $0.id == draft.id } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Picker("Приложение", selection: Binding(get: { draft.id }, set: select)) {
                    if selected == nil { Text("Новое приложение").tag(draft.id) }
                    ForEach(model.catalog.applications) { Text($0.name).tag($0.id) }
                }
                Button("Новое приложение", systemImage: "plus") { edit(Application()) }
                    .labelStyle(.iconOnly)
                    .help("Новое приложение")
                Button("Удалить приложение", systemImage: "trash", role: .destructive) {
                    confirmingDeletion = true
                }
                .disabled(selected == nil)
            }
            TextField("Название", text: $draft.name)
            VStack(alignment: .leading, spacing: 6) {
                Text("Домены, по одному на строку").font(.headline)
                Text("Для поддоменов используйте *.example.com. Сам example.com укажите отдельно.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                TextEditor(text: $domains)
                    .font(.system(.body, design: .monospaced))
                    .accessibilityLabel("Домены приложения")
                    .border(.quaternary)
            }
            Button("Сохранить приложение") {
                draft.domains = domains.components(separatedBy: .newlines)
                if let saved = model.saveApplication(draft) { edit(saved) }
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(16)
        .disabled(model.busy)
        .alert("Удалить приложение?", isPresented: $confirmingDeletion, presenting: selected) { application in
            Button("Удалить", role: .destructive) {
                Task {
                    if await model.deleteApplication(application.id) {
                        edit(model.catalog.applications.first ?? Application())
                    }
                }
            }
            Button("Отмена", role: .cancel) {}
        } message: { application in
            let references = model.catalog.profiles(using: application.id).map(\.name)
            if references.isEmpty {
                Text("Приложение «\(application.name)» и его список доменов будут удалены.")
            } else {
                Text("Если приложение «\(application.name)» сейчас не используется активным фильтром, оно будет удалено из профилей: \(references.joined(separator: ", ")).")
            }
        }
    }

    private func select(_ id: UUID) {
        if let application = model.catalog.applications.first(where: { $0.id == id }) { edit(application) }
    }

    private func edit(_ application: Application) {
        draft = application
        domains = application.domains.joined(separator: "\n")
    }
}

private struct FilterSummary: View {
    @ObservedObject var model: ProfilesModel

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            if let status = model.status, status.running, let active = status.profile {
                Text("\(active.name) · \(active.countries.joined(separator: ", "))").font(.headline)
                Text("Контролируемых IP: \(status.addressCount)").foregroundStyle(.secondary)
                if let issue = status.routeIssue {
                    Text(issue).foregroundStyle(.secondary)
                } else if status.checks.isEmpty {
                    Text("Ожидается соединение к доменам профиля.").foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(status.checks, id: \.path) { check in
                                Text([check.path, check.country, check.ip, check.message]
                                    .compactMap { $0 }.joined(separator: " · "))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: min(80, CGFloat(status.checks.count) * 20))
                }
                if !status.unresolved.isEmpty {
                    Text("Без ответа DNS: \(status.unresolved.joined(separator: ", "))").foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                if let check = model.lastFilterCheck { CheckRow(check: check) }
            } else {
                Text(model.enabled ? "Нет активного профиля." : "Системный фильтр выключен.")
                    .foregroundStyle(.secondary)
            }
        }
        .font(.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct HistoryView: View {
    @ObservedObject var model: ProfilesModel
    @State private var confirming = false

    private var history: [IPInfoCheck] {
        (model.filterHistory + model.manualHistory).sorted { $0.time > $1.time }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button("Проверить текущий выход") { Task { await model.checkExit() } }
                    .disabled(model.checkingExit)
                if model.checkingExit { ProgressView().controlSize(.small) }
                Spacer()
                Button("Очистить журнал", role: .destructive) { confirming = true }
                    .disabled(history.isEmpty || model.checkingExit)
            }
            if model.historyClearPending != nil {
                Text("Очистка журнала расширения будет завершена, когда фильтр ответит.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if history.isEmpty {
                ContentUnavailableView("Проверок ещё нет", systemImage: "clock")
            } else {
                List(Array(history.enumerated()), id: \.offset) { _, check in
                    CheckRow(check: check).padding(.vertical, 4)
                }
            }
        }
        .padding(16)
        .disabled(model.busy)
        .confirmationDialog("Очистить журнал проверок?", isPresented: $confirming) {
            Button("Очистить журнал", role: .destructive) { Task { await model.clearHistory() } }
        }
    }
}

private struct CheckRow: View {
    let check: IPInfoCheck

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(check.message).fontWeight(.medium)
            Text([check.time.formatted(date: .abbreviated, time: .standard), check.profile,
                  check.country, check.ip, check.expected.isEmpty ? nil : "Разрешены " + check.expected.joined(separator: ", "),
                  check.path].compactMap { $0 }.joined(separator: " · "))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .font(.callout)
    }
}
