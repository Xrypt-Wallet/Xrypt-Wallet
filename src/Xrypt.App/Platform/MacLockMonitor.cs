using System.Reflection;
using System.Runtime.InteropServices;
using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>What the macOS watch could set up.</summary>
/// <param name="Session">Whether the screen-locked notification is observed.</param>
/// <param name="Sleep">Whether the will-sleep notification is observed.</param>
internal readonly record struct MacInstall(bool Session, bool Sleep);

/// <summary>The macOS part of <see cref="ScreenLockMonitor"/>: locks the wallet when the screen locks and before the
/// computer sleeps, through the Objective-C runtime and no package.
///
/// A session lock is the distributed notification <c>com.apple.screenIsLocked</c> (the <c>NSDistributedNotificationCenter</c>,
/// which loginwindow posts to when the screen locks). Sleep is <c>NSWorkspaceWillSleepNotification</c> from the
/// notification center of <c>NSWorkspace.sharedWorkspace</c>, which the system posts before it sleeps and waits for
/// the handlers to return. The handler therefore finishes the work before it returns, which is the rule of the other
/// two parts.
///
/// One small class is made at run time (<c>objc_allocateClassPair</c>, <c>class_addMethod</c>) with two methods whose
/// implementations are <see cref="UnmanagedCallersOnlyAttribute"/> functions here. One instance of it observes both
/// notifications and is never released: the center keeps no strong reference to an observer, and the watch lives as
/// long as the program. Observers are added on the main thread, where the notifications are delivered.</summary>
internal static class MacLockMonitor
{
    /// <summary>The longest the sleep handler is waited for. The system waits for a will-sleep handler for much longer;
    /// the wallet's own work is done in a second or two.</summary>
    internal static readonly TimeSpan SleepWait = TimeSpan.FromSeconds(10);

    /// <summary>The name of the distributed notification posted when the screen locks.</summary>
    internal const string ScreenIsLockedName = "com.apple.screenIsLocked";

    /// <summary>The name of the workspace notification posted before the computer sleeps.</summary>
    internal const string WillSleepName = "NSWorkspaceWillSleepNotification";

    private const string ClassName = "XryptLockObserver";
    private const int DeliverImmediately = 4; // NSNotificationSuspensionBehaviorDeliverImmediately

    private static readonly object Gate = new();
    private static bool _installed;
    private static bool _sessionObserved, _sleepObserved;
    private static IntPtr _observer;
    private static Action? _onSessionLock, _onSleep;

    /// <summary>Starts observing, once for the life of the program; a second call only replaces the two callbacks (a
    /// test does that). The callbacks run on the thread that receives the notification, which is the main thread,
    /// and the sleep callback must finish its work before it returns.</summary>
    /// <param name="onSessionLock">Called when the screen locks.</param>
    /// <param name="onSleep">Called before the computer sleeps.</param>
    /// <param name="requireMainThread">Whether to refuse to start off the main thread (the program does; a test runs
    /// on a thread of its own and pumps that thread's run loop).</param>
    public static MacInstall Install(Action onSessionLock, Action onSleep, bool requireMainThread)
    {
        lock (Gate)
        {
            _onSessionLock = onSessionLock;
            _onSleep = onSleep;
            if (_installed)
            {
                return new MacInstall(_sessionObserved, _sleepObserved);
            }

            try
            {
                if (requireMainThread && pthread_main_np() == 0)
                {
                    Log.Warn("The macOS lock watch was not started on the main thread.");
                    return new MacInstall(false, false);
                }

                ObserveBoth();
                _installed = true;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or BadImageFormatException)
            {
                Log.Warn("The macOS lock watch could not be started: " + ex.GetType().Name);
            }

            return new MacInstall(_sessionObserved, _sleepObserved);
        }
    }

    /// <summary>Returns the message for the user when an observer could not be added, or null when both were.</summary>
    internal static string? Describe(bool session, bool sleep) =>
        (session, sleep) switch
        {
            (true, true) => null,
            (false, true) => Refused("the session locks", still: "the computer sleeps"),
            (true, false) => Refused("the computer sleeps", still: "the session locks"),
            _ => "macOS did not accept the requests to report when the session locks or the computer sleeps, so Xrypt cannot lock at those moments. The idle lock still works, with its time set in Settings.",
        };

    private static string Refused(string what, string still) =>
        $"macOS did not accept the request to report when {what}, so Xrypt cannot lock at that moment. It still locks when {still}, and the idle lock still works, with its time set in Settings.";

    private static void ObserveBoth()
    {
        // The two frameworks hold the classes; a program that has not shown a window yet may not have loaded them.
        NativeLibrary.Load("/System/Library/Frameworks/Foundation.framework/Foundation");
        NativeLibrary.Load("/System/Library/Frameworks/AppKit.framework/AppKit");

        _observer = MakeObserver();
        IntPtr add = Sel("addObserver:selector:name:object:suspensionBehavior:");

        IntPtr distributed = Msg(Cls("NSDistributedNotificationCenter"), Sel("defaultCenter"));
        if (distributed != IntPtr.Zero)
        {
            MsgAdd(distributed, add, _observer, Sel("screenLocked:"), NSString(ScreenIsLockedName), IntPtr.Zero, DeliverImmediately);
            _sessionObserved = true;
        }

        IntPtr workspace = Msg(Cls("NSWorkspace"), Sel("sharedWorkspace"));
        IntPtr center = workspace == IntPtr.Zero ? IntPtr.Zero : Msg(workspace, Sel("notificationCenter"));
        if (center != IntPtr.Zero)
        {
            MsgAddLocal(center, Sel("addObserver:selector:name:object:"), _observer, Sel("willSleep:"), NSString(WillSleepName), IntPtr.Zero);
            _sleepObserved = true;
        }
    }

    /// <summary>Makes the observer class (or finds it, when this process made it already) and one instance.</summary>
    private static IntPtr MakeObserver()
    {
        IntPtr cls = objc_getClass(ClassName);
        if (cls == IntPtr.Zero)
        {
            cls = objc_allocateClassPair(objc_getClass("NSObject"), ClassName, IntPtr.Zero);
            if (cls == IntPtr.Zero)
            {
                throw new InvalidOperationException("The observer class could not be created.");
            }

            AddMethod(cls, "screenLocked:", nameof(OnScreenLocked));
            AddMethod(cls, "willSleep:", nameof(OnWillSleep));
            objc_registerClassPair(cls);
        }

        IntPtr instance = Msg(Msg(cls, Sel("alloc")), Sel("init"));
        if (instance == IntPtr.Zero)
        {
            throw new InvalidOperationException("The observer could not be created.");
        }

        return instance;
    }

    private static void AddMethod(IntPtr cls, string selector, string implementation)
    {
        // The function pointer of an UnmanagedCallersOnly method, as the runtime documents getting it.
        MethodInfo method = typeof(MacLockMonitor).GetMethod(implementation, BindingFlags.NonPublic | BindingFlags.Static)
                            ?? throw new InvalidOperationException("Missing " + implementation);
        IntPtr imp = method.MethodHandle.GetFunctionPointer();
        if (!class_addMethod(cls, Sel(selector), imp, "v@:@"))
        {
            throw new InvalidOperationException("The method " + selector + " could not be added.");
        }
    }

    // - (void)screenLocked:(NSNotification *)note
    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static void OnScreenLocked(IntPtr self, IntPtr command, IntPtr notification) => Deliver(_onSessionLock, "locking");

    // - (void)willSleep:(NSNotification *)note, which the system waits to return before it sleeps
    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static void OnWillSleep(IntPtr self, IntPtr command, IntPtr notification) => Deliver(_onSleep, "sleeping");

    private static void Deliver(Action? callback, string what)
    {
        // An exception must not leave an unmanaged-callable method: it would end the program.
        try
        {
            callback?.Invoke();
        }
        catch (Exception ex)
        {
            Log.Warn("The handler for " + what + " failed: " + ex.GetType().Name);
        }
    }

    /// <summary>Posts the screen-locked notification to the distributed center, as the system does (for the tests).</summary>
    internal static void PostScreenLocked()
    {
        IntPtr center = Msg(Cls("NSDistributedNotificationCenter"), Sel("defaultCenter"));
        MsgPostDistributed(center, Sel("postNotificationName:object:userInfo:deliverImmediately:"), NSString(ScreenIsLockedName), IntPtr.Zero, IntPtr.Zero, 1);
    }

    /// <summary>Posts the will-sleep notification to the workspace center, as the system does (for the tests). The
    /// center delivers it before this returns.</summary>
    internal static void PostWillSleep()
    {
        IntPtr center = Msg(Msg(Cls("NSWorkspace"), Sel("sharedWorkspace")), Sel("notificationCenter"));
        MsgPostLocal(center, Sel("postNotificationName:object:"), NSString(WillSleepName), IntPtr.Zero);
    }

    /// <summary>Runs the run loop of the calling thread for a short time, so a distributed notification posted to
    /// this process is delivered (for the tests, which have no main run loop).</summary>
    internal static void PumpRunLoop(double seconds) => CFRunLoopRunInMode(NSString("kCFRunLoopDefaultMode"), seconds, 0);

    private static readonly Dictionary<string, IntPtr> Strings = [];

    /// <summary>Makes an NSString that is kept for the life of the program (a handful of names).</summary>
    private static IntPtr NSString(string value)
    {
        lock (Strings)
        {
            if (!Strings.TryGetValue(value, out IntPtr made))
            {
                IntPtr allocated = Msg(Cls("NSString"), Sel("alloc"));
                made = MsgString(allocated, Sel("initWithUTF8String:"), value);
                Strings[value] = made;
            }

            return made;
        }
    }

    private static IntPtr Cls(string name) => objc_getClass(name);

    private static IntPtr Sel(string name) => sel_registerName(name);

    private const string ObjC = "/usr/lib/libobjc.dylib";
    private const string LibSystem = "/usr/lib/libSystem.dylib";
    private const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

    [DllImport(ObjC)]
    private static extern IntPtr objc_getClass([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport(ObjC)]
    private static extern IntPtr sel_registerName([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport(ObjC)]
    private static extern IntPtr objc_allocateClassPair(IntPtr superclass, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, IntPtr extraBytes);

    [DllImport(ObjC)]
    private static extern void objc_registerClassPair(IntPtr cls);

    [DllImport(ObjC)]
    [return: MarshalAs(UnmanagedType.I1)]
    private static extern bool class_addMethod(IntPtr cls, IntPtr name, IntPtr imp, [MarshalAs(UnmanagedType.LPUTF8Str)] string types);

    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern IntPtr Msg(IntPtr receiver, IntPtr selector);

    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern IntPtr MsgString(IntPtr receiver, IntPtr selector, [MarshalAs(UnmanagedType.LPUTF8Str)] string argument);

    // addObserver:selector:name:object:suspensionBehavior:
    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern void MsgAdd(IntPtr receiver, IntPtr selector, IntPtr observer, IntPtr observerSelector, IntPtr name, IntPtr sender, nint suspensionBehavior);

    // addObserver:selector:name:object:
    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern void MsgAddLocal(IntPtr receiver, IntPtr selector, IntPtr observer, IntPtr observerSelector, IntPtr name, IntPtr sender);

    // postNotificationName:object:userInfo:deliverImmediately: (BOOL is one byte)
    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern void MsgPostDistributed(IntPtr receiver, IntPtr selector, IntPtr name, IntPtr sender, IntPtr userInfo, byte deliverImmediately);

    // postNotificationName:object:
    [DllImport(ObjC, EntryPoint = "objc_msgSend")]
    private static extern void MsgPostLocal(IntPtr receiver, IntPtr selector, IntPtr name, IntPtr sender);

    [DllImport(LibSystem)]
    private static extern int pthread_main_np();

    [DllImport(CoreFoundation)]
    private static extern int CFRunLoopRunInMode(IntPtr mode, double seconds, byte returnAfterSourceHandled);
}
