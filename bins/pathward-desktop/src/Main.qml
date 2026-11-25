import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    visible: true
    width: 760
    height: 520
    title: qsTr("Pathwarden approval")
    color: "#161616"

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 24
        spacing: 14

        Label { text: qsTr("Pathwarden"); font.pixelSize: 28; color: "#ffd60a" }
        Label { text: backend.loggedIn ? qsTr("Profile: %1").arg(backend.profile) : qsTr("Select a local profile"); color: "#eeeeee" }

        RowLayout {
            Layout.fillWidth: true
            TextField { id: server; Layout.fillWidth: true; placeholderText: qsTr("HTTPS server URL"); text: "https://127.0.0.1" }
            TextField { id: ca; Layout.fillWidth: true; placeholderText: qsTr("Root CA PEM path") }
            Button { text: qsTr("Connect"); onClicked: backend.configure(server.text, ca.text) }
        }
        RowLayout {
            Layout.fillWidth: true
            TextField { id: profile; Layout.fillWidth: true; placeholderText: qsTr("Profile / cluster") }
            TextField { id: device; Layout.fillWidth: true; placeholderText: qsTr("Identifier hint (optional)") }
            Button { text: qsTr("Log in"); enabled: !backend.loggedIn; onClicked: backend.login(profile.text, device.text) }
            Button { text: qsTr("Log out"); enabled: profile.text.length > 0; onClicked: backend.logout(profile.text) }
        }
        RowLayout {
            Layout.fillWidth: true
            Button { text: qsTr("Clean up local profile"); enabled: profile.text.length > 0; onClicked: backend.profileCleanup(profile.text) }
        }
        Label { text: qsTr("Approval review"); color: "#eeeeee"; font.pixelSize: 18 }
        Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: qsTr("Paste the request ID shown by the client to review and approve it on the configured server.")
            color: "#bbbbbb"
        }
        RowLayout {
            Layout.fillWidth: true
            TextField {
                id: request
                Layout.fillWidth: true
                placeholderText: qsTr("Action request ID (a1.…)")
                maximumLength: 67
                validator: RegularExpressionValidator { regularExpression: /^a1\.[a-f0-9]{64}$/ }
            }
            Button {
                text: qsTr("Review in browser")
                enabled: request.acceptableInput && request.text.length === 67
                onClicked: backend.reviewAction(request.text)
            }
        }
        Label { Layout.fillWidth: true; wrapMode: Text.Wrap; text: backend.browserStatus; color: "#bbbbbb"; visible: text.length > 0 }
        TextField {
            Layout.fillWidth: true
            text: backend.browserUrl
            readOnly: true
            selectByMouse: true
            visible: text.length > 0
            placeholderText: qsTr("Validated sign-in URL")
        }
        Label { Layout.fillWidth: true; wrapMode: Text.Wrap; text: backend.status; color: "#bbbbbb" }
        Item { Layout.fillHeight: true }
    }
}
