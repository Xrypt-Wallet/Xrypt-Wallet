using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the eye on every masked field of the create, add and Manage screens.</summary>
internal static partial class Program
{
    private static void ClickOn(Window window, Control target)
    {
        Point center = target.TranslatePoint(new Point(target.Bounds.Width / 2, target.Bounds.Height / 2), window) ?? default;
        window.MouseMove(center, RawInputModifiers.None);
        window.MouseDown(center, MouseButton.Left, RawInputModifiers.None);
        window.MouseUp(center, MouseButton.Left, RawInputModifiers.None);
        Pump(100);
    }

    /// <summary>Checks that every masked password, passphrase and key field of the create, add and Manage screens has an
    /// eye. Tab reaches it from the field, a click shows the typing and leaves the focus in the field, a second click hides
    /// it, a key press on the focused eye does the same and keeps the focus there, and a field that goes out of sight is
    /// masked again.</summary>
    private static void CheckRevealButtons(string outDir)
    {
        var failed = new List<string>();

        void Eye(Window window, string id, string? typed = null) => EyeCheck(window, id, id + ".Reveal", typed, failed);

        CheckRevealScreens(Eye, failed, outDir);
        Expect(failed.Count == 0,
            "Reveal buttons ok: each password, passphrase and key field of the create, add and Manage screens has an eye that Tab reaches and a click or key press works, and a field out of sight is masked again.",
            "Reveal buttons: " + string.Join("; ", failed));
    }

    /// <summary>Checks one masked field and its eye. Tab reaches the eye, a click shows the typing and keeps it in the field,
    /// a second click hides it, Space on the focused eye does the same, and focus leaving both masks the field again.</summary>
    private static void EyeCheck(Window window, string id, string eyeId, string? typed, List<string> failed)
    {
        {
            TextBox? box = FindIn<TextBox>(window, id);
            RevealButton? eye = FindIn<RevealButton>(window, eyeId);
            if (box is null || eye is null)
            {
                failed.Add($"{id}: field found={box is not null}, eye found={eye is not null}");
                return;
            }

            if (box.RevealPassword || eye.IsChecked == true)
            {
                failed.Add($"{id}: starts shown");
            }

            window.MouseMove(new Point(2, 2), RawInputModifiers.None);
            box.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Tab);
            if (!eye.IsFocused)
            {
                failed.Add($"{id}: Tab from the field reached {Describe(Focused(window))}");
            }

            eye.BringIntoView(); // the pointer clicks where the eye sits on screen
            Settle(); // the scroll and layout finish before the pointer goes there
            ClickOn(window, eye);
            bool shown = box.RevealPassword && eye.IsChecked == true && box.IsFocused && (typed is null || box.Text == typed);
            ClickOn(window, eye);
            bool hidden = !box.RevealPassword && eye.IsChecked == false && box.IsFocused && (typed is null || box.Text != typed);
            if (!shown || !hidden)
            {
                failed.Add($"{id}: click shows={shown}, second click hides={hidden} (focus in the field: {box.IsFocused})");
            }

            // By key, Space on the focused eye shows and Space again hides, with the focus staying on the eye.
            window.MouseMove(new Point(2, 2), RawInputModifiers.None);
            eye.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Space);
            bool byKey = box.RevealPassword && eye.IsFocused;
            Tap(window, PhysicalKey.Space);
            bool byKeyAgain = !box.RevealPassword && eye.IsFocused && eye.IsChecked == false;
            if (!byKey || !byKeyAgain)
            {
                failed.Add($"{id}: Space on the eye shows={byKey}, hides again={byKeyAgain}");
            }

            // While shown the focus may return to the field; once it leaves both the field and the eye, the field is masked again.
            Tap(window, PhysicalKey.Space);
            Tap(window, PhysicalKey.Tab, RawInputModifiers.Shift);
            bool backInField = box.RevealPassword && box.IsFocused;
            Tap(window, PhysicalKey.Tab); // to the eye, since a text box hides its text as the focus leaves it
            Tap(window, PhysicalKey.Space);
            Tap(window, PhysicalKey.Tab); // out of both
            bool left = !box.RevealPassword && eye.IsChecked == false && !eye.IsFocused && !box.IsFocused;
            if (!backInField || !left)
            {
                failed.Add($"{id}: shown, focus back in the field keeps it={backInField}; focus away from both masks it={left}");
            }
        }
    }

    private delegate void EyeOn(Window window, string id, string? typed = null);

    private static void CheckRevealScreens(EyeOn Eye, List<string> failed, string outDir)
    {
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.DuressPassword.Set("duress-granite-77");
        create.DuressPasswordConfirm.Set("duress-granite-77");
        create.RealPassphrase = create.RealPassphraseConfirm = "a long passphrase";
        Window w = ShowContent(new CreateWalletView { DataContext = create });
        try
        {
            Eye(w, "Create.Password", "granite-otter-lantern-41");
            Eye(w, "Create.PasswordConfirm", "granite-otter-lantern-41");
            Eye(w, "Create.DuressPassword", "duress-granite-77");
            Eye(w, "Create.DuressPasswordConfirm", "duress-granite-77");
            Eye(w, "Create.Passphrase");
            Eye(w, "Create.PassphraseConfirm");

            // Switched off with the duress password shown, the field is masked when it comes back.
            ClickOn(w, FindIn<RevealButton>(w, "Create.DuressPassword.Reveal")!);
            create.EnableDuress = false;
            Pump(150);
            create.EnableDuress = true;
            Pump(150);
            if (FindIn<TextBox>(w, "Create.DuressPassword")!.RevealPassword)
            {
                failed.Add("Create.DuressPassword: shown again after its section was switched off and on");
            }

            FindIn<Control>(w, "Create.Password")!.BringIntoView();
            Settle();
            ClickOn(w, FindIn<RevealButton>(w, "Create.Password.Reveal")!);
            SaveFrame(w, outDir, "sheets-create-reveal");
        }
        finally
        {
            w.Close();
        }

        var add = (AddWalletViewModel)AddWalletNewWithSeed();
        add.NewPassphrase = add.NewPassphraseConfirm = "a long passphrase";
        w = ShowContent(new AddWalletView { DataContext = add });
        try
        {
            Eye(w, "AddWallet.Passphrase");
            Eye(w, "AddWallet.PassphraseConfirm");
        }
        finally
        {
            w.Close();
        }

        var keys = (AddWalletViewModel)AddWalletKeys();
        keys.Mode = 2;
        keys.ImportSpendKey = SampleTxId(70);
        w = ShowContent(new AddWalletView { DataContext = keys });
        try
        {
            Eye(w, "AddWallet.ViewKey");
            Eye(w, "AddWallet.SpendKey");
        }
        finally
        {
            w.Close();
        }

        WalletViewModel wallet = Wallet();
        wallet.OpenManageCommand.Execute(null);
        w = ShowWallet(wallet);
        try
        {
            wallet.ManageSection = 2;
            wallet.RevealPassword.Set("granite-otter-lantern-41");
            Pump(150);
            Eye(w, "Manage.RevealPassword", "granite-otter-lantern-41");
            ClickOn(w, FindIn<RevealButton>(w, "Manage.RevealPassword.Reveal")!);
            wallet.CloseManageCommand.Execute(null);
            wallet.OpenManageCommand.Execute(null);
            wallet.ManageSection = 2;
            Pump(150);
            if (FindIn<TextBox>(w, "Manage.RevealPassword")!.RevealPassword)
            {
                failed.Add("Manage.RevealPassword: still shown when the sheet was opened again");
            }

            wallet.ManageSection = 3;
            wallet.RemovePassword.Set("granite-otter-lantern-41");
            Pump(150);
            Eye(w, "Manage.RemovePassword", "granite-otter-lantern-41");
        }
        finally
        {
            w.Close();
        }
    }
}
