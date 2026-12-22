#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="${JAVA_HOME:-$PWD/../android-toolchain/jdk}"
export ANDROID_HOME="${ANDROID_HOME:-$PWD/../android-toolchain/sdk}"
BT="$ANDROID_HOME/build-tools/34.0.0"
ANDROID_JAR="$ANDROID_HOME/platforms/android-34/android.jar"
export PATH="$JAVA_HOME/bin:$PATH"
export _JAVA_OPTIONS="${_JAVA_OPTIONS:--Xmx640m}"
VERSION_CODE="${VERSION_CODE:-9}"
VERSION_NAME="${VERSION_NAME:-1.1}"
sed -i "s/android:versionCode=\"[0-9]*\"/android:versionCode=\"$VERSION_CODE\"/; s/android:versionName=\"[^\"]*\"/android:versionName=\"$VERSION_NAME\"/" AndroidManifest.xml 2>/dev/null || true
grep -q versionCode AndroidManifest.xml || sed -i "s/package=\"com.kang.adblocker\"/package=\"com.kang.adblocker\" android:versionCode=\"$VERSION_CODE\" android:versionName=\"$VERSION_NAME\"/" AndroidManifest.xml
rm -rf build && mkdir -p build/compiled build/gen build/classes build/dex
"$BT/aapt2" compile --dir res -o build/compiled/res.zip
"$BT/aapt2" link -o build/unsigned.apk -I "$ANDROID_JAR" --manifest AndroidManifest.xml -A assets --java build/gen build/compiled/res.zip
find src build/gen -name '*.java' > build/sources.txt
javac -encoding UTF-8 -source 8 -target 8 -nowarn -cp "$ANDROID_JAR" -d build/classes @build/sources.txt
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output build/dex $(find build/classes -name '*.class')
cp build/unsigned.apk build/with-dex.apk
(cd build/dex && zip -q ../with-dex.apk classes*.dex)
"$BT/zipalign" -f 4 build/with-dex.apk build/aligned.apk
if [ ! -f debug.keystore ]; then
  cp ../manhuale/debug.keystore debug.keystore 2>/dev/null || keytool -genkeypair -keystore debug.keystore -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Metronome Debug,O=Kang,C=TW"
fi
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android --key-pass pass:android --out build/AdBarrier-next.apk build/aligned.apk
"$BT/apksigner" verify --verbose build/AdBarrier-next.apk
ls -lh build/AdBarrier-next.apk; sha256sum build/AdBarrier-next.apk
