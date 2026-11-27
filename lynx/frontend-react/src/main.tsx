import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ConfigProvider, theme } from 'antd'
import App from './App'
import ErrorBoundary from './components/ErrorBoundary'
import './index.css'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 30_000,
    },
  },
})

// Plain light theme. Default Ant Design look on purpose: a working console
// should look like a tool someone uses every day, not a themed demo.
const lynxTheme = {
  algorithm: theme.defaultAlgorithm,
  token: {
    colorBgBase: '#ffffff',
    colorBgContainer: '#ffffff',
    colorBgElevated: '#ffffff',
    colorBorder: '#dfe3e8',
    colorBorderSecondary: '#e6e8ec',
    colorText: '#1f2329',
    colorTextSecondary: '#4a5260',
    colorTextTertiary: '#6b7280',
    colorPrimary: '#1a56db',
    colorError: '#b42318',
    colorWarning: '#b54708',
    colorSuccess: '#177245',
    colorLink: '#1a56db',
    fontFamily: 'system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif',
    fontSize: 13,
    borderRadius: 4,
    borderRadiusSM: 3,
    lineHeight: 1.5,
    controlHeight: 30,
    controlHeightSM: 24,
  },
  components: {
    Table: {
      headerBg: '#f7f8fa',
      headerColor: '#4a5260',
      rowHoverBg: '#f7f8fa',
      borderColor: '#e6e8ec',
      cellPaddingBlock: 8,
      cellPaddingInline: 12,
      headerBorderRadius: 0,
    },
    Badge: { colorBorderBg: 'transparent' },
    Tag: { defaultBg: '#f2f4f7', defaultColor: '#4a5260' },
    Button: { defaultBg: '#ffffff', defaultBorderColor: '#dfe3e8', defaultColor: '#1f2329' },
    Card: { colorBgContainer: '#ffffff', colorBorderSecondary: '#e6e8ec' },
    Layout: { headerBg: '#ffffff', siderBg: '#ffffff', bodyBg: '#f4f5f7' },
    Menu: {
      itemBg: '#ffffff',
      itemColor: '#4a5260',
      itemHoverColor: '#1f2329',
      itemSelectedColor: '#1a56db',
      itemSelectedBg: 'rgba(26,86,219,0.07)',
      itemHeight: 40,
    },
    Select: { colorBgContainer: '#ffffff', colorBorder: '#dfe3e8' },
    Input: { colorBgContainer: '#ffffff', colorBorder: '#dfe3e8', activeBorderColor: '#1a56db' },
  },
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <ConfigProvider theme={lynxTheme}>
        <ErrorBoundary>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </ErrorBoundary>
      </ConfigProvider>
    </QueryClientProvider>
  </StrictMode>
)
