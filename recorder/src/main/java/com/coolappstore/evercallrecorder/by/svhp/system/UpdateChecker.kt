package com.coolappstore.evercallrecorder.by.svhp.system

import android.content.Context
import java.io.File

/**
 * Cipherline Hardening: Recorder in-app network updater permanently disabled (zero telemetry / zero APK downloads).
 */
data class ReleaseInfo(
    val tagName: String,
    val apkUrl: String?
)

suspend fun fetchLatestRelease(apiUrl: String): ReleaseInfo? = null
fun isNewerVersion(latest: String, current: String): Boolean = false
fun getApkDestinationFile(): File = File("/dev/null")
fun isApkReadyToInstall(context: Context, version: String): Boolean = false
fun saveDownloadedVersion(context: Context, version: String) {}
fun clearDownloadedApk(context: Context) {}
fun enqueueApkDownload(context: Context, apkUrl: String): Long? = null
fun installApkAndScheduleDelete(context: Context, file: File) {}
