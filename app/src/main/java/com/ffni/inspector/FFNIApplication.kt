package com.ffni.inspector

import android.app.Application
import android.content.ContentResolver
import com.ffni.inspector.analysis.SessionAnalyzer
import com.ffni.inspector.analysis.SessionImporter
import com.ffni.inspector.capture.CaptureController
import com.ffni.inspector.capture.GamePackages
import com.ffni.inspector.data.AppDatabase
import com.ffni.inspector.data.SettingsStore
import com.ffni.inspector.export.ExportManager
import com.ffni.inspector.intelligence.LiveIntelligenceEngine
import com.ffni.inspector.terminal.TerminalEngine
import com.ffni.inspector.ui.overlay.LiveOverlayController

class AppContainer(context: Application) {
    private val appContext = context.applicationContext

    val database: AppDatabase = AppDatabase.build(appContext)
    val settings: SettingsStore = SettingsStore(appContext)
    val gamePackages: GamePackages = GamePackages(appContext)
    val captureController: CaptureController =
        CaptureController(appContext, database, settings, gamePackages)
    val liveIntelligence: LiveIntelligenceEngine =
        LiveIntelligenceEngine(appContext, database, captureController)
    val analyzer: SessionAnalyzer = SessionAnalyzer()
    val importer: SessionImporter = SessionImporter()
    val exportManager: ExportManager = ExportManager(appContext, database, analyzer)
    val terminal: TerminalEngine = TerminalEngine(database, captureController, exportManager)
    val liveOverlay: LiveOverlayController =
        LiveOverlayController(appContext, captureController, liveIntelligence)
    val contentResolver: ContentResolver get() = appContext.contentResolver
}

class FFNIApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
