import { contextBridge, ipcRenderer } from 'electron'

contextBridge.exposeInMainWorld('guardianDesktop', {
  platform: process.platform,
  exportPdf: (payload) => ipcRenderer.invoke('guardian:export-pdf', payload),
})
