package com.msnguard.vpn

import android.content.SharedPreferences

/** SharedPreferences over a plain map: the paths under test only read/write strings. */
internal class V359FakePrefs : SharedPreferences {
    val store = HashMap<String, Any?>()

    private val editor = object : SharedPreferences.Editor {
        override fun putString(key: String, value: String?): SharedPreferences.Editor { store[key] = value; return this }
        override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor { store[key] = values; return this }
        override fun putInt(key: String, value: Int): SharedPreferences.Editor { store[key] = value; return this }
        override fun putLong(key: String, value: Long): SharedPreferences.Editor { store[key] = value; return this }
        override fun putFloat(key: String, value: Float): SharedPreferences.Editor { store[key] = value; return this }
        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor { store[key] = value; return this }
        override fun remove(key: String): SharedPreferences.Editor { store.remove(key); return this }
        override fun clear(): SharedPreferences.Editor { store.clear(); return this }
        override fun commit(): Boolean = true
        override fun apply() {}
    }

    override fun getAll(): MutableMap<String, *> = HashMap(store)
    override fun getString(key: String, defValue: String?): String? = (store[key] as? String) ?: defValue
    override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? =
        (store[key] as? MutableSet<String>) ?: defValues
    override fun getInt(key: String, defValue: Int): Int = (store[key] as? Int) ?: defValue
    override fun getLong(key: String, defValue: Long): Long = (store[key] as? Long) ?: defValue
    override fun getFloat(key: String, defValue: Float): Float = (store[key] as? Float) ?: defValue
    override fun getBoolean(key: String, defValue: Boolean): Boolean = (store[key] as? Boolean) ?: defValue
    override fun contains(key: String): Boolean = store.containsKey(key)
    override fun edit(): SharedPreferences.Editor = editor
    override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) {}
    override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) {}
}
