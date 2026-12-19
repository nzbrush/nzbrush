// JavaScript for Automation, hosted by macOS /usr/bin/osascript.
ObjC.import("AppKit");
ObjC.bindFunction("getppid", ["int", []]);
function run(argv) {
    const app = $.NSApplication.sharedApplication;
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
    const link = $.NSURL.URLWithString(argv[0]);
    const parent = $.getppid();
    ObjC.registerSubclass({
        name: "NZBrushStatusTarget",
        methods: {
            "openWebUI:": {
                types: ["void", ["id"]],
                implementation: function () {
                    $.NSWorkspace.sharedWorkspace.openURL(link);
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
    const item = $.NSStatusBar.systemStatusBar.statusItemWithLength($.NSVariableStatusItemLength);
    item.button.title = "NZB";
    item.button.toolTip = "NZBrush";
    item.button.target = target;
    item.button.action = "openWebUI:";
    const timer = $.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(
        2, target, "checkHost:", null, true
    );
    app.run;
    timer.invalidate;
    $.NSStatusBar.systemStatusBar.removeStatusItem(item);
}
