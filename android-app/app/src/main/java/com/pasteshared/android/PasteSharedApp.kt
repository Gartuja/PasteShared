package com.pasteshared.android

import android.app.Application
import com.pasteshared.android.data.SecureVaultStorage
import com.pasteshared.android.data.VaultRepository

class PasteSharedApp : Application() {
    lateinit var storage: SecureVaultStorage
        private set
    lateinit var repository: VaultRepository
        private set

    override fun onCreate() {
        super.onCreate()
        storage = SecureVaultStorage(this)
        repository = VaultRepository(this)
    }
}
