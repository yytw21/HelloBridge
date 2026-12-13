Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public class CredUiTest {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CREDUI_INFO {
        public int cbSize;
        public IntPtr hwndParent;
        public string pszMessageText;
        public string pszCaptionText;
        public IntPtr hbmBanner;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode)]
    public static extern uint CredUIPromptForWindowsCredentials(
        ref CREDUI_INFO pUiInfo,
        uint dwAuthError,
        ref uint pulAuthPackage,
        IntPtr pvInAuthBuffer,
        uint ulInAuthBufferSize,
        out IntPtr ppvOutAuthBuffer,
        out uint pulOutAuthBufferSize,
        ref bool pfSave,
        uint dwFlags
    );

    [DllImport("ole32.dll")]
    public static extern void CoTaskMemFree(IntPtr pv);

    public static void Show() {
        var info = new CREDUI_INFO();
        info.cbSize = Marshal.SizeOf(info);
        info.pszCaptionText = "HelloBridge Credential Provider Test";
        info.pszMessageText = "Select HelloBridge tile to test phone biometric unlock";
        uint pkg = 0;
        IntPtr outBuf;
        uint outSize;
        bool save = false;
        uint res = CredUIPromptForWindowsCredentials(ref info, 0, ref pkg, IntPtr.Zero, 0, out outBuf, out outSize, ref save, 0);
        Console.WriteLine("CredUI returned: " + res + " (outSize=" + outSize + ")");
        if (outBuf != IntPtr.Zero) CoTaskMemFree(outBuf);
    }
}
"@
[CredUiTest]::Show()
