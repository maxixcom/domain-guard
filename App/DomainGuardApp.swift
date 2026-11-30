import SwiftUI

@main
struct DomainGuardApp: App {
    @StateObject private var model = ProfilesModel()

    var body: some Scene {
        WindowGroup("DomainGuard") {
            ProfilesView(model: model)
                .frame(minWidth: 760, minHeight: 700)
                .task {
                    while !Task.isCancelled {
                        await model.refresh()
                        try? await Task.sleep(for: .seconds(2))
                    }
                }
        }
        .defaultSize(width: 920, height: 780)
    }
}

private struct ProfilesView: View {
    @ObservedObject var model: ProfilesModel

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selectedID) {
                ForEach(model.profiles) { profile in
                    HStack {
                        Text(profile.name)
                        Spacer()
                        Text(profile.country).foregroundStyle(.secondary)
                    }
                    .tag(profile.id)
                }
            }
            .navigationTitle("Профили")
            .navigationSplitViewColumnWidth(min: 180, ideal: 215)
            .toolbar {
                Button("Новый профиль", systemImage: "plus") { model.create() }
                    .help("Создать профиль")
            }
            .disabled(model.busy)
        } detail: {
            VStack(alignment: .leading, spacing: 16) {
                Form {
                    TextField("Название", text: $model.name)
                    TextField("Страна выхода", text: $model.country)
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Домены, по одному на строку")
                    TextEditor(text: $model.domains)
                        .font(.system(.body, design: .monospaced))
                        .accessibilityLabel("Контролируемые домены")
                        .frame(minHeight: 180)
                        .border(.quaternary)
                }
                .layoutPriority(1)
                HStack {
                    Button("Сохранить") { model.save() }
                    Button("Применить профиль") { Task { await model.apply() } }
                        .buttonStyle(.borderedProminent)
                    if model.enabled {
                        Button("Отключить все профили") { Task { await model.clearProfile() } }
                            .disabled(model.status?.profile == nil)
                        Menu {
                            Button("Выключить системный фильтр") { Task { await model.disable() } }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                        }
                        .fixedSize()
                        .help("Управление системным фильтром")
                        .accessibilityLabel("Управление системным фильтром")
                    }
                    if model.busy { ProgressView().controlSize(.small) }
                }
                if !model.message.isEmpty {
                    Text(model.message).font(.callout)
                }
                Divider()
                statusView
                Divider()
                ipInfoView
            }
            .padding(20)
            .disabled(model.busy)
        }
        .onChange(of: model.selectedID) { model.select() }
    }

    @ViewBuilder private var statusView: some View {
        if let status = model.status, status.running, let active = status.profile {
            VStack(alignment: .leading, spacing: 5) {
                Text("\(active.name) · ожидается \(active.country)").font(.headline)
                Text("Контролируемых IP: \(status.addressCount)").foregroundStyle(.secondary)
                if !status.unresolved.isEmpty {
                    Text("Без ответа DNS: \(status.unresolved.joined(separator: ", "))")
                        .foregroundStyle(.secondary)
                }
                if let issue = status.routeIssue {
                    Text(issue).foregroundStyle(.secondary)
                } else if status.checks.isEmpty {
                    Text("Ожидается соединение к доменам профиля.").foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(status.checks, id: \.path) { check in
                                Text([check.path, check.country, check.ip, check.message].compactMap { $0 }.joined(separator: " · "))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: 100)
                }
            }
            .font(.callout)
        } else if model.status?.running == true {
            Text("Все профили отключены. Трафик пропускается.")
                .foregroundStyle(.secondary)
        } else {
            Text(model.enabled ? "Системный фильтр ещё не запущен." : "Системный фильтр выключен.")
                .foregroundStyle(.secondary)
        }
    }

    private var ipInfoView: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text("IPinfo").font(.headline)
                Spacer()
                if model.checkingExit { ProgressView().controlSize(.small) }
                Button("Проверить текущий выход") { Task { await model.checkExit() } }
                    .disabled(model.checkingExit)
            }
            checkRow("Последняя проверка фильтра", check: model.lastFilterCheck, empty: "Проверок ещё не было.")
            checkRow("Проверка выхода приложения", check: model.lastManualCheck, empty: "Запустите проверку кнопкой выше.")
        }
        .font(.callout)
    }

    private func checkRow(_ title: String, check: IPInfoCheck?, empty: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).fontWeight(.medium)
            if let check {
                let expected = check.expectedCountry.map { "ожидалась \($0)" }
                Text([check.time.formatted(date: .abbreviated, time: .standard), check.profile,
                      check.country, check.ip, expected, check.path, check.message]
                    .compactMap { $0 }.joined(separator: " · "))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            } else {
                Text(empty).foregroundStyle(.secondary)
            }
        }
    }
}
