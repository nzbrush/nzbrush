// JavaScript for Automation, hosted by macOS /usr/bin/osascript.
ObjC.import("AppKit");
ObjC.bindFunction("getppid", ["int", []]);
function run(argv) {
    const app = $.NSApplication.sharedApplication;
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
    const link = $.NSURL.URLWithString(argv[0]);
    const parent = $.getppid();
    const input = $.NSFileHandle.fileHandleWithStandardInput;
    const output = $.NSFileHandle.fileHandleWithStandardOutput;
    const item = $.NSStatusBar.systemStatusBar.statusItemWithLength($.NSVariableStatusItemLength);
    const menu = $.NSMenu.alloc.initWithTitle("NZBrush");
    const status = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent("NZBrush", null, "");
    menu.addItem(status);
    let buffer = "";
    ObjC.registerSubclass({
        name: "NZBrushStatusTarget",
        methods: {
            "openWebUI:": {
                types: ["void", ["id"]],
                implementation: function () {
                    $.NSWorkspace.sharedWorkspace.openURL(link);
                }
            },
            "control:": {
                types: ["void", ["id"]],
                implementation: function (sender) {
                    const text = ObjC.unwrap(sender.representedObject) + "\n";
                    output.writeData($(text).dataUsingEncoding($.NSUTF8StringEncoding));
                }
            },
            "receive:": {
                types: ["void", ["id"]],
                implementation: function () {
                    const data = input.availableData;
                    if (Number(data.length) === 0) { app.terminate(null); return; }
                    buffer += ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding));
                    const lines = buffer.split("\n");
                    buffer = lines.pop();
                    if (lines.length) {
                        const label = lines.pop();
                        item.button.toolTip = label;
                        status.title = label;
                        item.button.title = /Paused|hold/.test(label) ? "NZB ‖" : "NZB";
                    }
                    input.waitForDataInBackgroundAndNotify;
                }
            },
            "checkHost:": {
                types: ["void", ["id"]],
                implementation: function () {
                    if (parent === 1 || $.getppid() !== parent) app.terminate(null);
                }
            }
        }
    });
    const target = $.NZBrushStatusTarget.alloc.init;
    item.button.title = "NZB";
    item.button.toolTip = "NZBrush";
    function add(label, verb) {
        const entry = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(label, verb ? "control:" : "openWebUI:", "");
        entry.target = target;
        if (verb) entry.representedObject = $(verb);
        menu.addItem(entry);
    }
    add("Open Web UI");
    menu.addItem($.NSMenuItem.separatorItem);
    add("Pause downloads", "pause");
    add("Pause for 15 min", "pause15");
    add("Resume downloads", "resume");
    menu.addItem($.NSMenuItem.separatorItem);
    add("Pause post-processing", "pausepp");
    add("Resume post-processing", "resumepp");
    item.menu = menu;
    const center = $.NSNotificationCenter.defaultCenter;
    center.addObserverSelectorNameObject(target, "receive:", $.NSFileHandleDataAvailableNotification, input);
    input.waitForDataInBackgroundAndNotify;
    const timer = $.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(
        2, target, "checkHost:", null, true
    );
    app.run;
    timer.invalidate;
    center.removeObserver(target);
    $.NSStatusBar.systemStatusBar.removeStatusItem(item);
}
