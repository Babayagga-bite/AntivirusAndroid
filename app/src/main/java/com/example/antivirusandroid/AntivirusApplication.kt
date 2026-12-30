package com.example.antivirusandroid

import android.app.Application
import com.example.antivirusandroid.data.repository.AntivirusRepository
import com.example.antivirusandroid.data.signature.ClamAvSignatureLoader
import com.example.antivirusandroid.domain.scan.ScanController
import com.example.antivirusandroid.ui.notification.ScanNotifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class AntivirusApplication : Application() {

    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    lateinit var repository: AntivirusRepository
        private set

    lateinit var scanController: ScanController
        private set

    override fun onCreate() {
        super.onCreate()
        repository = AntivirusRepository.getInstance(
            context = applicationContext,
            scope = applicationScope
        )
        scanController = ScanController(
            context = applicationContext,
            repository = repository,
            scope = applicationScope,
            notifier = ScanNotifier(applicationContext)
        )
        applicationScope.launch(Dispatchers.IO) {
            val clamAvSignatures = ClamAvSignatureLoader.load(this@AntivirusApplication)
            repository.addSignatures(clamAvSignatures)
        }
    }
}
