package com.riyadm.apkrepacker.activity

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import com.google.android.material.appbar.MaterialToolbar
import com.riyadm.apkrepacker.R
import com.riyadm.apkrepacker.analysis.ProjectScanner
import java.io.File
import kotlin.concurrent.thread

/** Lists what [ProjectScanner] finds in a decoded project; tapping a row opens it in the editor. */
class AnalysisActivity : BaseActivity() {

    private var worker: Thread? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val project = intent.getStringExtra(EXTRA_PROJECT)?.let(::File)
        if (project == null || !project.isDirectory) {
            finish()
            return
        }

        val toolbar = MaterialToolbar(this).apply {
            setTitle(R.string.analysis_title)
            setSubtitle(R.string.analysis_running)
            setNavigationIcon(R.drawable.ic_back)
            setNavigationOnClickListener { finish() }
        }
        val list = ListView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            addView(toolbar)
            addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
        }
        setContentView(root)

        worker = thread {
            val findings = ProjectScanner.scan(project)
            runOnUiThread { if (!isDestroyed) show(project, toolbar, list, findings) }
        }
    }

    private fun show(project: File, toolbar: MaterialToolbar, list: ListView, findings: List<ProjectScanner.Finding>) {
        toolbar.subtitle = getString(R.string.analysis_count, findings.size)
        list.adapter = object : ArrayAdapter<ProjectScanner.Finding>(this, android.R.layout.simple_list_item_2, android.R.id.text1, findings) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val row = super.getView(position, convertView, parent)
                val item = findings[position]
                row.findViewById<TextView>(android.R.id.text1).text = item.title
                row.findViewById<TextView>(android.R.id.text2).text =
                    "${getString(label(item.kind))} · ${item.file.relativeTo(project).path}"
                return row
            }
        }
        list.setOnItemClickListener { _, _, position, _ ->
            val item = findings[position]
            if (item.file.isFile) {
                startActivity(
                    Intent(this, TextEditorActivity::class.java)
                        .putExtra("filePath", item.file.absolutePath)
                        .putExtra("offset", item.offset),
                )
            }
        }
    }

    private fun label(kind: ProjectScanner.Kind) = when (kind) {
        ProjectScanner.Kind.INFO -> R.string.analysis_info
        ProjectScanner.Kind.PERMISSION -> R.string.analysis_permission
        ProjectScanner.Kind.EXPORTED -> R.string.analysis_exported
        ProjectScanner.Kind.SECRET -> R.string.analysis_secret
        ProjectScanner.Kind.URL -> R.string.analysis_url
    }

    override fun onDestroy() {
        worker?.interrupt()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_PROJECT = "projectPath"
    }
}
