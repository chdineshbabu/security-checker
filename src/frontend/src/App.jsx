import { useState, useEffect } from 'react';
import { jsPDF } from 'jspdf';
import './App.css';

function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(true);
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [currentView, setCurrentView] = useState('dashboard'); // 'dashboard', 'add-project', 'history', 'findings'

  // Add Project State
  const [repos, setRepos] = useState([]);
  const [selectedRepo, setSelectedRepo] = useState(null);
  const [branches, setBranches] = useState([]);
  const [selectedBranch, setSelectedBranch] = useState('main');
  const [reposLoading, setReposLoading] = useState(false);
  const [isCreating, setIsCreating] = useState(false);

  // History State
  const [selectedProject, setSelectedProject] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  // Findings State
  const [selectedScan, setSelectedScan] = useState(null);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [findingFilter, setFindingFilter] = useState('all'); // 'all', 'new', 'pending', 'resolved'

  // Polling for active scans
  useEffect(() => {
    let interval;
    const activeScans = scanHistory.some(s => s.status === 'running') ||
      projects.some(p => p.kbStatus === 'building');

    if (activeScans) {
      interval = setInterval(() => {
        if (currentView === 'dashboard') fetchProjects();
        if (currentView === 'history' && selectedProject) fetchScanHistory(selectedProject);
      }, 3000);
    }
    return () => clearInterval(interval);
  }, [scanHistory, projects, currentView, selectedProject]);

  useEffect(() => {
    fetchProjects();
  }, []);

  const fetchProjects = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/projects');
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const data = await res.json();
      setProjects(Array.isArray(data) ? data : []);
      setIsAuthenticated(true);
    } catch (err) {
      console.error('Failed to fetch projects', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchRepos = async () => {
    setReposLoading(true);
    try {
      const res = await fetch('/api/github/repos');
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const data = await res.json();
      setRepos(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Failed to fetch repos', err);
      setRepos([]);
    } finally {
      setReposLoading(false);
    }
  };

  const handleLogout = () => {
    window.location.href = '/auth/github/logout';
  };

  const handleRepoSelect = async (repo) => {
    setSelectedRepo(repo);
    try {
      const res = await fetch(`/api/github/branches?owner=${repo.owner}&repo=${repo.name}`);
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const data = await res.json();
      const branchList = Array.isArray(data) ? data : [];
      setBranches(branchList);
      setSelectedBranch(branchList.includes('main') ? 'main' : (branchList[0] || 'main'));
    } catch (err) {
      console.error('Failed to fetch branches', err);
    }
  };

  const retryScan = async (scanId) => {
    try {
      const res = await fetch(`/api/scans/${scanId}/retry`, {
        method: 'POST',
      });
      if (res.ok) {
        if (selectedProject) fetchScanHistory(selectedProject);
      } else {
        const data = await res.json();
        alert(`Retry failed: ${data.error}`);
      }
    } catch (err) {
      console.error('Retry error:', err);
    }
  };

  const removeProject = async (projectId) => {
    if (!window.confirm('Are you sure you want to remove this project? All scan history and security stories will be deleted permanently.')) {
      return;
    }

    try {
      const res = await fetch(`/api/projects/${projectId}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        fetchProjects();
      } else {
        const data = await res.json();
        alert(`Removal failed: ${data.error}`);
      }
    } catch (err) {
      console.error('Removal error:', err);
    }
  };

  const retryProject = async (projectId) => {
    try {
      const res = await fetch(`/api/projects/${projectId}/retry`, {
        method: 'POST',
      });
      if (res.ok) {
        fetchProjects();
      } else {
        const data = await res.json();
        alert(`Retry failed: ${data.error}`);
      }
    } catch (err) {
      console.error('Retry error:', err);
    }
  };

  const triggerFullScan = async (projectId) => {
    if (!window.confirm('This will re-scan the entire project and rebuild the Security Story. It may use significant AI tokens. Continue?')) {
      return;
    }
    try {
      const res = await fetch(`/api/projects/${projectId}/full-scan`, {
        method: 'POST',
      });
      if (res.ok) {
        fetchProjects();
        alert('Complete scan initiated in background.');
      } else {
        const data = await res.json();
        alert(`Full scan failed: ${data.error}`);
      }
    } catch (err) {
      console.error('Full scan error:', err);
    }
  };

  const fetchScanHistory = async (project) => {
    setSelectedProject(project);
    setCurrentView('history');
    setLoadingHistory(true);
    try {
      const res = await fetch(`/api/scans?projectId=${project._id}`);
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const data = await res.json();
      setScanHistory(data.scans || []);
    } catch (err) {
      console.error('Failed to fetch history', err);
    } finally {
      setLoadingHistory(false);
    }
  };

  const fetchScanFindings = async (scanId) => {
    setLoadingFindings(true);
    setCurrentView('findings');
    try {
      const res = await fetch(`/api/scans/${scanId}`);
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const data = await res.json();
      setSelectedScan(data);
    } catch (err) {
      console.error('Failed to fetch findings', err);
    } finally {
      setLoadingFindings(false);
    }
  };

  const exportToPDF = (scan) => {
    const doc = new jsPDF();
    const margin = 20;
    const pageWidth = doc.internal.pageSize.width;
    let y = 0;

    const newIssues = (scan.findings || []).filter(f => f.status === 'new');
    const pendingIssues = (scan.findings || []).filter(f => f.status === 'pending');
    const resolvedIssues = scan.resolvedFindings || [];

    const addFooter = (pageNum, totalPages) => {
      doc.setFontSize(9);
      doc.setTextColor(150, 150, 150);
      doc.setFont(undefined, 'normal');
      doc.text(`Repo Sentinel Professional Security Audit | Confidential`, margin, 287);
      doc.text(`Page ${pageNum} of ${totalPages}`, pageWidth - margin - 20, 287);
    };

    // ─── COVER PAGE ───
    doc.setFillColor(13, 17, 23);
    doc.rect(0, 0, pageWidth, 60, 'F');

    doc.setFontSize(28);
    doc.setTextColor(88, 166, 255);
    doc.setFont(undefined, 'bold');
    doc.text('REPO SENTINEL', margin, 35);

    doc.setFontSize(10);
    doc.setTextColor(139, 148, 158);
    doc.setFont(undefined, 'normal');
    doc.text('AI-POWERED CONTINUOUS SECURITY INTELLIGENCE', margin, 45);

    y = 80;

    doc.setFontSize(22);
    doc.setFillColor(33, 38, 45);
    doc.rect(margin, y - 10, pageWidth - (margin * 2), 20, 'F');
    doc.setTextColor(88, 166, 255);
    doc.text('SECURITY AUDIT REPORT', margin + 5, y + 3);
    y += 25;

    doc.setFontSize(10);
    doc.setTextColor(30, 30, 30);
    doc.setFont(undefined, 'bold');
    doc.text('AUDIT TARGET DETAILS', margin, y);
    y += 8;
    doc.setDrawColor(230, 230, 235);
    doc.line(margin, y, pageWidth - margin, y);
    y += 12;

    const metaItems = [
      ['Repository:', selectedProject?.githubRepoName || 'N/A'],
      ['Default Branch:', selectedProject?.defaultBranch || 'main'],
      ['Target Commit:', scan.commitSha || 'N/A'],
      ['Scan Date:', new Date(scan.createdAt).toLocaleString()],
      ['Build Version:', '2.5.0-pro'],
    ];

    doc.setFont(undefined, 'normal');
    metaItems.forEach(([label, value]) => {
      doc.setTextColor(100, 100, 100);
      doc.text(label, margin, y);
      doc.setTextColor(0, 0, 0);
      doc.setFont(undefined, 'bold');
      doc.text(String(value), margin + 45, y);
      doc.setFont(undefined, 'normal');
      y += 8;
    });
    y += 10;

    // ─── RISK SUMMARY ───
    doc.setFontSize(16);
    doc.setFont(undefined, 'bold');
    doc.setTextColor(0, 0, 0);
    doc.text('1. Executive Risk Summary', margin, y);
    y += 10;

    const summaryText = `This document provides a comprehensive security pulse of the ${selectedProject?.githubRepoName} repository. Our AI-driven analysis engine has inspected the codebase for common vulnerabilities, hardcoded secrets, and architectural weaknesses. The following report outlines discovered risks and provides actionable remediation steps to fortify your security posture.`;
    const splitSummary = doc.splitTextToSize(summaryText, pageWidth - (margin * 2));
    doc.setFontSize(10);
    doc.setFont(undefined, 'normal');
    doc.setTextColor(60, 60, 60);
    doc.text(splitSummary, margin, y);
    y += (splitSummary.length * 6) + 10;

    // Status summary boxes (New / Pending / Resolved)
    const statusStats = [
      { label: 'NEW', count: newIssues.length, color: [248, 81, 73], bg: [255, 235, 235] },
      { label: 'PENDING', count: pendingIssues.length, color: [210, 153, 34], bg: [255, 250, 230] },
      { label: 'RESOLVED', count: resolvedIssues.length, color: [35, 134, 54], bg: [240, 255, 240] },
    ];

    let statX = margin;
    const statWidth = (pageWidth - (margin * 2) - 10) / 3;
    statusStats.forEach(s => {
      doc.setFillColor(s.bg[0], s.bg[1], s.bg[2]);
      doc.setDrawColor(s.color[0], s.color[1], s.color[2]);
      doc.rect(statX, y, statWidth, 25, 'FD');
      doc.setFontSize(8);
      doc.setFont(undefined, 'bold');
      doc.setTextColor(s.color[0], s.color[1], s.color[2]);
      doc.text(s.label, statX + (statWidth / 2), y + 7, { align: 'center' });
      doc.setFontSize(14);
      doc.text(s.count.toString(), statX + (statWidth / 2), y + 18, { align: 'center' });
      statX += statWidth + 5;
    });
    y += 35;

    // Severity breakdown row
    const getSevCount = (s) => (scan.findings || []).filter(f => f.severity === s).length;
    const sevStats = [
      { label: 'CRITICAL', count: getSevCount('critical'), color: [248, 81, 73], bg: [255, 235, 235] },
      { label: 'HIGH', count: getSevCount('high'), color: [210, 153, 34], bg: [255, 250, 230] },
      { label: 'MEDIUM', count: getSevCount('medium'), color: [240, 136, 62], bg: [255, 245, 235] },
      { label: 'LOW', count: getSevCount('low'), color: [35, 134, 54], bg: [240, 255, 240] },
    ];
    statX = margin;
    const sevWidth = (pageWidth - (margin * 2) - 15) / 4;
    sevStats.forEach(s => {
      doc.setFillColor(s.bg[0], s.bg[1], s.bg[2]);
      doc.setDrawColor(s.color[0], s.color[1], s.color[2]);
      doc.rect(statX, y, sevWidth, 20, 'FD');
      doc.setFontSize(7);
      doc.setFont(undefined, 'bold');
      doc.setTextColor(s.color[0], s.color[1], s.color[2]);
      doc.text(s.label, statX + (sevWidth / 2), y + 6, { align: 'center' });
      doc.setFontSize(12);
      doc.text(s.count.toString(), statX + (sevWidth / 2), y + 15, { align: 'center' });
      statX += sevWidth + 5;
    });
    y += 30;

    // ─── RENDER FINDINGS SECTION ───
    const renderFindingsSection = (title, items, sectionColor) => {
      if (items.length === 0) return;
      if (y > 220) { doc.addPage(); y = 30; }

      doc.setFontSize(14);
      doc.setTextColor(sectionColor[0], sectionColor[1], sectionColor[2]);
      doc.setFont(undefined, 'bold');
      doc.text(title, margin, y);
      y += 10;

      items.forEach((f) => {
        const titleText = f.type || f.category || 'Security Finding';
        const description = f.description || 'No description available.';
        const recommendation = f.recommendation || 'No recommendation available.';

        const descLines = doc.splitTextToSize(`Description: ${description}`, pageWidth - (margin * 2) - 15);
        const recLines = doc.splitTextToSize(`Recommendation: ${recommendation}`, pageWidth - (margin * 2) - 15);
        const cardHeight = 35 + (descLines.length * 5) + (recLines.length * 5) + 5;

        if (y + cardHeight > 275) { doc.addPage(); y = 30; }

        const sev = sevStats.find(s => s.label === (f.severity || 'low').toUpperCase()) || sevStats[3];

        doc.setDrawColor(230, 230, 235);
        doc.setFillColor(254, 254, 255);
        doc.rect(margin, y, pageWidth - (margin * 2), cardHeight - 5, 'FD');

        doc.setFillColor(sev.color[0], sev.color[1], sev.color[2]);
        doc.rect(margin, y, 3, cardHeight - 5, 'F');

        doc.setFontSize(8);
        doc.setFont(undefined, 'bold');
        doc.setTextColor(sev.color[0], sev.color[1], sev.color[2]);
        doc.text(sev.label, margin + 8, y + 8);

        doc.setFontSize(11);
        doc.setTextColor(0, 0, 0);
        doc.text(titleText, margin + 40, y + 8);

        doc.setFontSize(9);
        doc.setFont(undefined, 'italic');
        doc.setTextColor(88, 166, 255);
        doc.text(`FILE: ${f.filePath}${f.lineStart ? ` (L${f.lineStart}-L${f.lineEnd})` : ''}`, margin + 8, y + 16);

        doc.setFont(undefined, 'normal');
        doc.setTextColor(60, 60, 60);
        doc.setFontSize(9);
        doc.text(descLines, margin + 8, y + 25);

        doc.setTextColor(0, 0, 0);
        doc.setFont(undefined, 'bold');
        doc.text(recLines, margin + 8, y + 25 + (descLines.length * 5) + 2);

        y += cardHeight;
      });
    };

    // Section 2: New Issues
    if (y > 220) { doc.addPage(); y = 30; }
    doc.setFontSize(16);
    doc.setTextColor(0, 0, 0);
    doc.setFont(undefined, 'bold');
    doc.text('2. Vulnerability Details', margin, y);
    y += 12;

    if (newIssues.length === 0 && pendingIssues.length === 0 && resolvedIssues.length === 0) {
      doc.setFontSize(11);
      doc.setFont(undefined, 'normal');
      doc.setTextColor(35, 134, 54);
      doc.text('No security issues were identified in this audit. The system remains protected.', margin, y);
    } else {
      renderFindingsSection('New Issues', newIssues, [248, 81, 73]);
      renderFindingsSection('Pending Issues (Unresolved)', pendingIssues, [210, 153, 34]);
      renderFindingsSection('Resolved Issues', resolvedIssues, [35, 134, 54]);
    }

    const totalPages = doc.internal.getNumberOfPages();
    for (let i = 1; i <= totalPages; i++) {
      doc.setPage(i);
      addFooter(i, totalPages);
    }

    const fileName = `RS_Report_${selectedProject?.githubRepoName || 'Audit'}_${new Date().toISOString().split('T')[0]}.pdf`;
    doc.save(fileName);
  };


  const createProject = async () => {
    if (!selectedRepo) return;
    setIsCreating(true);
    try {
      const res = await fetch('/api/projects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: selectedRepo.name,
          githubRepoId: selectedRepo.id,
          githubRepoName: selectedRepo.full_name,
          installationId: 12345,
          defaultBranch: selectedBranch,
        }),
      });
      if (res.status === 401) {
        setIsAuthenticated(false);
        return;
      }
      const project = await res.json();

      setCurrentView('dashboard');
      fetchProjects();
    } catch (err) {
      console.error('Failed to create project', err);
    } finally {
      setIsCreating(false);
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="login-container">
        <div className="login-card">
          <h1>🛡️ Repo Sentinel</h1>
          <p>Secure your code with AI-powered vulnerability scanning.</p>
          <a href="/auth/github/login" className="btn-primary">Login with GitHub</a>
        </div>
      </div>
    );
  }

  return (
    <div className="app-container">
      <nav className="sidebar">
        <div className="logo" onClick={() => setCurrentView('dashboard')} style={{ cursor: 'pointer' }}>
          🛡️ <span>Repo Sentinel</span>
        </div>
        <ul className="nav-links">
          <li className={currentView === 'dashboard' ? 'active' : ''} onClick={() => setCurrentView('dashboard')}>Dashboard</li>
          <li className={currentView === 'add-project' ? 'active' : ''} onClick={() => { setCurrentView('add-project'); fetchRepos(); }}>Add Repository</li>
        </ul>
        <div className="user-profile">
          <div className="avatar">JS</div>
          <div className="user-info">
            <span>Lead Dev</span>
            <button className="btn-logout" onClick={handleLogout}>Logout</button>
          </div>
        </div>
      </nav>

      <main className="content">
        {loading ? (
          <div className="loader">Building your security cockpit...</div>
        ) : (
          <section className="view-container">
            {currentView === 'dashboard' && (
              <>
                <header style={{ marginBottom: '3rem' }}>
                  <h1>Project Dashboard</h1>
                  <p style={{ color: 'var(--text-secondary)' }}>Monitor and manage your repository security posture.</p>
                </header>

                {projects.length === 0 ? (
                  <div className="empty-state">
                    <p>No projects added yet. Start by connecting your GitHub repositories.</p>
                    <button className="btn-primary" style={{ width: 'auto', margin: '1rem auto' }} onClick={() => { setCurrentView('add-project'); fetchRepos(); }}>
                      Connect GitHub Repo
                    </button>
                  </div>
                ) : (
                  <div className="project-grid">
                    {projects.map(p => (
                      <div key={p._id} className="project-card">
                        <h3>{p.githubRepoName}</h3>
                        <p className="branch">{p.defaultBranch}</p>

                        {p.kbStatus === 'building' && (
                          <div className="scan-progress-container">
                            <div className="scan-status-text">
                              <span className="pulse">Building Security Story...</span>
                            </div>
                            <div className="scan-progress-bar-bg">
                              <div className="scan-progress-bar" style={{ width: '60%' }}></div>
                            </div>
                          </div>
                        )}

                        <div className="stats">
                          <span className={`status-badge ${p.kbStatus === 'complete' ? 'protected' : 'building'}`}>
                            {p.kbStatus === 'complete' ? '🛡️ Protected' : '🏗️ Building'}
                          </span>
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                            {p.lastScanAt ? new Date(p.lastScanAt).toLocaleDateString() : 'New'}
                          </span>
                        </div>

                        <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1.5rem' }}>
                          <button className="btn-secondary" onClick={() => fetchScanHistory(p)} style={{ flex: 1, padding: '0.6rem' }}>
                            History
                          </button>
                          <button className="btn-secondary" onClick={() => triggerFullScan(p._id)} style={{ flex: 1, padding: '0.6rem' }}>
                            🚀 Full Scan
                          </button>
                          <button
                            className="btn-secondary"
                            onClick={() => removeProject(p._id)}
                            style={{ width: '45px', padding: '0', display: 'grid', placeItems: 'center', color: 'var(--danger)' }}
                          >
                            🗑️
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {currentView === 'add-project' && (
              <div className="add-project-wizard">
                <header style={{ marginBottom: '3rem' }}>
                  <h1>Add New Project</h1>
                  <p style={{ color: 'var(--text-secondary)' }}>Connect a new repository to start automated security audits.</p>
                </header>
                <div className="card">
                  <h2>Select Repository</h2>
                  <p>Choose a repository to integrate with Repo Sentinel.</p>
                  {reposLoading ? (
                    <div className="loader">Searching your GitHub repositories...</div>
                  ) : (
                    <>
                      <div className="repo-list">
                        {repos.map(repo => (
                          <div
                            key={repo.id}
                            className={`repo-item ${selectedRepo?.id === repo.id ? 'selected' : ''}`}
                            onClick={() => handleRepoSelect(repo)}
                          >
                            {repo.full_name}
                          </div>
                        ))}
                      </div>

                      {selectedRepo && (
                        <div className="branch-select-container">
                          <label>Default Branch</label>
                          <div className="custom-select-wrapper">
                            <select value={selectedBranch} onChange={(e) => setSelectedBranch(e.target.value)}>
                              {branches.length > 0 ? (
                                branches.map(b => <option key={b} value={b}>{b}</option>)
                              ) : (
                                <option value="main">main</option>
                              )}
                            </select>
                          </div>
                          <button className="btn-primary" onClick={createProject} disabled={isCreating} style={{ width: '100%' }}>
                            {isCreating ? 'Initializing...' : 'Connect & Protect'}
                          </button>
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            )}

            {currentView === 'history' && (
              <div className="history-view">
                <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '3rem' }}>
                  <div>
                    <h1>Scan History</h1>
                    <p style={{ color: 'var(--text-muted)' }}>Detailed audit logs for {selectedProject?.githubRepoName}.</p>
                  </div>
                  <button className="btn-secondary" onClick={() => setCurrentView('dashboard')}>
                    ← Back to Dashboard
                  </button>
                </header>

                {loadingHistory ? (
                  <div className="loader">Fetching scan logs...</div>
                ) : (
                  <div className="history-list">
                    {scanHistory.map(scan => (
                      <div key={scan._id} className="history-item">
                        <div className="scan-meta">
                          <strong>{new Date(scan.createdAt).toLocaleString()}</strong>
                          <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
                            <span className="sha">{scan.commitSha.substring(0, 7)}</span>
                            <span className="pushed-by">by {scan.pushedBy}</span>
                          </div>
                        </div>

                        <div className="scan-results">
                          {scan.status === 'failed' ? (
                            <span className="severity-indicator none">Failed</span>
                          ) : scan.status === 'running' ? (
                            <span className="severity-indicator none">Running...</span>
                          ) : (
                            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                              {(scan.newCount || 0) > 0 && <span style={{ color: '#f85149', fontWeight: 600, fontSize: '0.85rem' }}>🆕 {scan.newCount}</span>}
                              {(scan.pendingCount || 0) > 0 && <span style={{ color: '#d29922', fontWeight: 600, fontSize: '0.85rem' }}>⚠️ {scan.pendingCount}</span>}
                              {(scan.resolvedCount || 0) > 0 && <span style={{ color: '#238636', fontWeight: 600, fontSize: '0.85rem' }}>✅ {scan.resolvedCount}</span>}
                              {scan.findingCount === 0 && (scan.resolvedCount || 0) === 0 && <span style={{ color: '#238636', fontWeight: 600, fontSize: '0.85rem' }}>✅ Clean</span>}
                            </div>
                          )}
                          <button className="btn-secondary" onClick={() => fetchScanFindings(scan._id)} style={{ padding: '0.6rem 1.25rem' }}>
                            View Issues
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {currentView === 'findings' && (
              <div className="findings-view">
                {loadingFindings ? (
                  <div className="loader">Analyzing results...</div>
                ) : (
                  <div className="findings-list">
                    <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '3rem' }}>
                      <div>
                        <h1>Vulnerability Report</h1>
                        <p style={{ color: 'var(--text-muted)' }}>Scan results for {selectedProject?.githubRepoName}.</p>
                      </div>
                      <div style={{ display: 'flex', gap: '1rem' }}>
                        <button className="btn-secondary" onClick={() => setCurrentView('history')}>
                          ← Back to History
                        </button>
                        <button className="btn-primary" onClick={() => exportToPDF(selectedScan)} style={{ background: 'var(--accent)', color: 'black' }}>
                          📥 Download PDF Report
                        </button>
                      </div>
                    </header>

                    <div className="scan-summary-bar">
                      <div className="summary-card">
                        <label>🆕 New</label>
                        <div className="value" style={{ color: '#f85149' }}>{selectedScan.newCount || 0}</div>
                      </div>
                      <div className="summary-card">
                        <label>⚠️ Pending</label>
                        <div className="value" style={{ color: '#d29922' }}>{selectedScan.pendingCount || 0}</div>
                      </div>
                      <div className="summary-card">
                        <label>✅ Resolved</label>
                        <div className="value" style={{ color: '#238636' }}>{selectedScan.resolvedCount || 0}</div>
                      </div>
                      <div className="summary-card">
                        <label>Scan Time</label>
                        <div className="value">{(selectedScan.scanDurationMs / 1000).toFixed(1)}s</div>
                      </div>
                    </div>

                    {/* Filter Tabs */}
                    <div className="finding-filter-tabs" style={{ display: 'flex', gap: '0.5rem', marginBottom: '1.5rem' }}>
                      {['all', 'new', 'pending', 'resolved'].map(tab => (
                        <button
                          key={tab}
                          className={`btn-secondary ${findingFilter === tab ? 'active-tab' : ''}`}
                          onClick={() => setFindingFilter(tab)}
                          style={{
                            padding: '0.5rem 1.25rem',
                            textTransform: 'capitalize',
                            ...(findingFilter === tab ? {
                              background: tab === 'new' ? 'rgba(248,81,73,0.15)' :
                                tab === 'pending' ? 'rgba(210,153,34,0.15)' :
                                tab === 'resolved' ? 'rgba(35,134,54,0.15)' : 'rgba(88,166,255,0.15)',
                              borderColor: tab === 'new' ? '#f85149' :
                                tab === 'pending' ? '#d29922' :
                                tab === 'resolved' ? '#238636' : 'var(--accent)',
                              color: tab === 'new' ? '#f85149' :
                                tab === 'pending' ? '#d29922' :
                                tab === 'resolved' ? '#238636' : 'var(--accent)',
                            } : {}),
                          }}
                        >
                          {tab === 'all' ? `All (${selectedScan.findingCount + (selectedScan.resolvedCount || 0)})` :
                           tab === 'new' ? `🆕 New (${selectedScan.newCount || 0})` :
                           tab === 'pending' ? `⚠️ Pending (${selectedScan.pendingCount || 0})` :
                           `✅ Resolved (${selectedScan.resolvedCount || 0})`}
                        </button>
                      ))}
                    </div>

                    {(() => {
                      const activeFindings = selectedScan.findings || [];
                      const resolvedFindings = selectedScan.resolvedFindings || [];
                      let displayFindings;

                      if (findingFilter === 'all') {
                        displayFindings = [...activeFindings, ...resolvedFindings.map(f => ({ ...f, status: 'resolved' }))];
                      } else if (findingFilter === 'resolved') {
                        displayFindings = resolvedFindings.map(f => ({ ...f, status: 'resolved' }));
                      } else {
                        displayFindings = activeFindings.filter(f => f.status === findingFilter);
                      }

                      if (displayFindings.length === 0) {
                        return <div className="empty-state">No {findingFilter === 'all' ? '' : findingFilter} issues found.</div>;
                      }

                      return (
                        <div className="findings-grid">
                          {displayFindings.map((f, i) => (
                            <div key={i} className={`finding-card ${f.status === 'resolved' ? 'resolved' : f.severity}`} style={{
                              ...(f.status === 'resolved' ? { opacity: 0.7, borderLeftColor: '#238636' } : {}),
                            }}>
                              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '0.5rem' }}>
                                <span className={`severity-tag ${f.severity}`}>{(f.severity || 'info').toUpperCase()}</span>
                                <span style={{
                                  fontSize: '0.7rem',
                                  padding: '0.15rem 0.5rem',
                                  borderRadius: '4px',
                                  fontWeight: 600,
                                  background: f.status === 'new' ? 'rgba(248,81,73,0.15)' :
                                    f.status === 'resolved' ? 'rgba(35,134,54,0.15)' : 'rgba(210,153,34,0.15)',
                                  color: f.status === 'new' ? '#f85149' :
                                    f.status === 'resolved' ? '#238636' : '#d29922',
                                }}>
                                  {f.status === 'new' ? '🆕 NEW' : f.status === 'resolved' ? '✅ RESOLVED' : '⚠️ PENDING'}
                                </span>
                              </div>
                              <h4 className="finding-title" style={f.status === 'resolved' ? { textDecoration: 'line-through' } : {}}>{f.type || f.category}</h4>
                              <code className="file-link">{f.filePath}</code>
                              <p className="finding-desc">{f.description}</p>
                            </div>
                          ))}
                        </div>
                      );
                    })()}
                  </div>
                )}
              </div>
            )}

          </section>
        )}
      </main>
    </div>
  );
}

export default App;
